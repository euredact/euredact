// The node's cloud transport against a scripted service: retries, polling,
// failures, malformed answers, long documents sent in parts, offsets, and
// what every request carries. Retry-After: 0 keeps the retries instant.

import assert from "node:assert/strict";
import { test } from "node:test";

import { DOC, answerFor, context, params, pkg, run, service } from "./helpers.mjs";

const cloud = (over = {}) => params({ mode: "cloud", countries: ["NL"], ...over });
const now = { "retry-after": "0" };
const reply = (statusCode, body, headers = {}) => ({ statusCode, headers, body });
const REDACTED = "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]";

async function redacted(svc, over = {}, options = {}) {
  const [[out]] = await run(context([{}], cloud(over), { svc, ...options }));
  return out.json;
}

async function refused(svc, over = {}) {
  try {
    await run(context([{}], cloud(over), { svc }));
  } catch (e) {
    return e;
  }
  assert.fail("expected the node to stop");
}

// ── Retries ────────────────────────────────────────────────────────────────

test("a rate limit is retried until it clears, with one idempotency key", async () => {
  const svc = service({ script: [reply(429, { error: "slow down" }, now), reply(429, { error: "slow down" }, now)] });
  assert.equal((await redacted(svc)).redacted, REDACTED);
  const keys = svc.redacts().map((c) => c.headers["Idempotency-Key"]);
  assert.equal(keys.length, 3);
  assert.equal(new Set(keys).size, 1);
});

for (const status of [500, 502, 503, 504]) {
  test(`a ${status} is retried`, async () => {
    const svc = service({ script: [reply(status, { error: "busy" }, now)] });
    assert.equal((await redacted(svc)).redacted, REDACTED);
    assert.equal(svc.calls.length, 2);
  });
}

test("a server failing four times in a row stops the item, saying what happened", async () => {
  const svc = service({ script: Array(4).fill(reply(503, { error: "busy" }, now)) });
  const e = await refused(svc);
  assert.equal(e.message, "The euRedact service is not available right now");
  assert.match(e.description, /503/);
  assert.equal(svc.calls.length, 4, "one try and three retries");
});

test("a rate limit that does not clear stops the item, saying so", async () => {
  const svc = service({ script: Array(4).fill(reply(429, { error: "slow down" }, now)) });
  const e = await refused(svc);
  assert.equal(e.message, "The euRedact service is rate limiting this workflow");
  assert.equal(svc.calls.length, 4);
});

test("a dropped connection is retried, and four in a row stop the item", async () => {
  const drop = new Error("socket hang up");
  const once = service({ script: [drop] });
  assert.equal((await redacted(once)).redacted, REDACTED);
  // Without Retry-After the backoff is random up to 2^attempt s; four drops take a while.
  const always = service({ script: [drop, drop, drop, drop] });
  const e = await refused(always);
  assert.equal(e.message, "Could not reach the euRedact service");
  assert.match(e.description, /socket hang up/);
});

test("the daily quota, no credit, a too-long text and a bad request are not retried", async () => {
  const cases = [
    [reply(429, { error: "quota", detail: { used: 100, limit: 100 } }), "The euRedact account's daily quota is used up"],
    [reply(402, { error: "no credit" }), "The euRedact account has no credit left"],
    [reply(413, { error: "too large" }), "The 'Text' is too long for one euRedact request"],
    [reply(400, { error: "country not supported" }), "country not supported"],
    [reply(401, { error: "invalid API key" }), "The euRedact API key was not accepted"],
    [reply(403, { error: "forbidden" }), "The euRedact API key was not accepted"],
  ];
  for (const [first, message] of cases) {
    const svc = service({ script: [first] });
    const e = await refused(svc);
    assert.equal(e.message, message);
    assert.equal(svc.calls.length, 1, `${first.statusCode} must not be retried`);
  }
});

test("a refusal is a NodeApiError with the status and a description of what to do", async () => {
  const e = await refused(service({ script: [reply(402, { error: "no credit" })] }));
  assert.equal(e.constructor.name, "NodeApiError");
  assert.equal(e.httpCode, "402");
  assert.match(e.description, /euRedact console/);
});

// ── Malformed answers (rules-engine#246) ──────────────────────────────────

for (const [what, body] of [["an empty object", {}], ["an HTML page", "<html><body>Sign in</body></html>"], ["entities that are not a list", { entities: "none" }], ["null", null]]) {
  test(`an answer that is ${what} stops the item instead of leaving names in clear`, async () => {
    const e = await refused(service({ script: [reply(200, body)] }));
    assert.equal(e.message, "The euRedact service sent an answer this node cannot read");
    assert.match(e.description, /Nothing was redacted/);
  });
}

test("a malformed answer under continue on fail is the item's error, and no text is output", async () => {
  const [[out]] = await run(context([{ id: 1 }], cloud(), { svc: service({ script: [reply(200, {})] }), continueOnFail: true }));
  assert.equal(out.json.error, "The euRedact service sent an answer this node cannot read");
  assert.equal(out.json.redacted, undefined);
});

// ── Polling ────────────────────────────────────────────────────────────────

test("a job is polled until done, through still-running answers and a server hiccup", async () => {
  const svc = service({ script: [
    reply(202, { job_id: "job-9" }, { location: "/v1/jobs/job-9" }),
    reply(200, { status: "running" }, now),
    reply(503, { error: "busy" }, now),
  ] });
  assert.equal((await redacted(svc)).redacted, REDACTED);
  assert.deepEqual(svc.calls.map((c) => `${c.method} ${c.url}`), [
    "POST https://api.test/v1/redact",
    "GET https://api.test/v1/jobs/job-9",
    "GET https://api.test/v1/jobs/job-9",
    "GET https://api.test/v1/jobs/job-9",
  ]);
  assert.ok(svc.calls.slice(1).every((c) => c.headers["Idempotency-Key"] === svc.calls[0].headers["Idempotency-Key"]));
});

test("without a Location header the job is found by its id, and an absolute URL on the same host is followed", async () => {
  const byId = service({ script: [reply(202, { job_id: "job-7" })] });
  await redacted(byId);
  assert.equal(byId.calls[1].url, "https://api.test/v1/jobs/job-7");
  const absolute = service({ script: [reply(202, {}, { location: "https://api.test/v1/jobs/job-8" })] });
  await redacted(absolute);
  assert.equal(absolute.calls[1].url, "https://api.test/v1/jobs/job-8");
});

test("a job that fails while polled stops the item with the service's reason", async () => {
  const svc = service({ script: [
    reply(202, { job_id: "job-5" }, { location: "/v1/jobs/job-5" }),
    reply(502, { error: "inference failed", detail: { job_id: "job-5", reason: "model timeout" } }),
  ] });
  const e = await refused(svc);
  assert.equal(e.message, "euRedact could not process this text");
  assert.match(e.description, /job-5/);
  assert.match(e.description, /model timeout/);
  assert.equal(svc.calls.length, 2, "a failed job is not retried");
});

test("a polled answer without entities is refused like a direct one", async () => {
  const svc = service({ script: [reply(202, {}, { location: "/v1/jobs/j" }), reply(200, { redacted_text: "x" })] });
  const e = await refused(svc);
  assert.equal(e.message, "The euRedact service sent an answer this node cannot read");
});

// ── What every request carries, and where it goes ─────────────────────────

test("every request says who is calling, and only redactions carry an idempotency key", async () => {
  const long = Array.from({ length: 40 }, (_, i) => `Paragraaf ${i}: Bas Verhoeven schreef over het dossier. `.repeat(8)).join("\n\n");
  const svc = service({ script: [reply(202, {}, { location: "/v1/jobs/j" })] });
  await redacted(svc, { text: long, replacement: "token" });
  assert.ok(svc.calls.length > 3, "parts, a poll and the grouping call");
  for (const c of svc.calls) {
    assert.equal(c.credential, "euredactApi");
    assert.equal(c.headers["X-Euredact-Client"], `n8n/${pkg.version}`);
    assert.match(c.headers["X-Euredact-SDK"], /^euredact-js\/\d+\.\d+\.\d+$/);
    assert.equal(c.json, true);
    assert.equal(c.returnFullResponse, true);
    assert.ok(c.timeout > 0);
  }
  const group = svc.calls.filter((c) => c.url.endsWith("/v1/people/group"));
  assert.equal(group.length, 1);
  assert.equal(group[0].headers["Idempotency-Key"], undefined);
});

for (const [base, url] of [
  ["https://api.test/", "https://api.test/v1/redact"],
  ["https://gw.example.com/euredact", "https://gw.example.com/euredact/v1/redact"],
  ["http://localhost:8080", "http://localhost:8080/v1/redact"],
  ["http://127.0.0.1:8080", "http://127.0.0.1:8080/v1/redact"],
  ["", "https://api.euredact.dev/v1/redact"],
  // Without a scheme, https:// is meant (rules-engine#295).
  ["gw.example.com", "https://gw.example.com/v1/redact"],
  ["api.euredact.dev/", "https://api.euredact.dev/v1/redact"],
]) {
  test(`base URL ${JSON.stringify(base)} sends to ${url}`, async () => {
    const svc = service();
    await redacted(svc, {}, { credentials: { apiKey: "k", baseUrl: base, tokenKey: "" } });
    assert.equal(svc.calls[0].url, url);
  });
}

for (const base of ["http://gw.example.com", "ftp://gw.example.com"]) {
  test(`base URL ${base} is refused before anything is sent`, async () => {
    const svc = service();
    const [[out]] = await run(context([{}], cloud(), { svc, credentials: { apiKey: "k", baseUrl: base, tokenKey: "" }, continueOnFail: true }));
    assert.match(out.json.error, /https/);
    assert.equal(svc.calls.length, 0);
  });
}

test("a job on another host is never polled with the key", async () => {
  const svc = service({ script: [reply(202, {}, { location: "https://evil.example/v1/jobs/1" })] });
  const e = await refused(svc);
  assert.match(e.message + (e.description ?? ""), /not on https:\/\/api\.test/);
  assert.equal(svc.calls.length, 1);
});

// ── What is sent ───────────────────────────────────────────────────────────

test("only the masked text and the country leave the instance", async () => {
  const svc = service();
  await redacted(svc, { countries: ["nl"] });
  const [body] = svc.redacts().map((c) => c.body);
  assert.deepEqual(Object.keys(body).sort(), ["country", "language", "priority", "text"]);
  assert.equal(body.country, "NL");
  assert.equal(body.text, "Bas Verhoeven, IBAN [BANK_ACCOUNT], mail [EMAIL]");
});

test("emoji and other text outside the basic plane keep the offsets right", async () => {
  const text = "📞🙂 Bas Verhoeven 👋 belt over 𝔡𝔦𝔞𝔟𝔢𝔱𝔢𝔰 en diabetes, mail bas@example.nl ✉️";
  const out = await redacted(service(), { text });
  assert.equal(out.redacted, "📞🙂 [PERSON_NAME] 👋 belt over 𝔡𝔦𝔞𝔟𝔢𝔱𝔢𝔰 en [MEDICAL_CONDITION], mail [EMAIL] ✉️");
});

// ── Long documents: parts and people across them ───────────────────────────

const LONG = Array.from({ length: 60 }, (_, i) =>
  `Paragraaf ${i}. ${i % 10 === 0 ? "Bas Verhoeven belde, IBAN NL91 ABNA 0417 1643 00. " : ""}` +
  "Het dossier werd besproken en de volgende stappen werden vastgelegd. ".repeat(4)).join("\n\n");

test("a long document goes in parts, every name in it is masked, and its offsets hold", async () => {
  assert.ok(LONG.length > 12_000);
  const svc = service();
  const out = await redacted(svc, { text: LONG });
  assert.ok(svc.redacts().length > 1, "sent in parts");
  assert.ok(svc.redacts().every((c) => c.body.text.length <= 12_000));
  assert.ok(!out.redacted.includes("Bas Verhoeven"));
  assert.ok(!out.redacted.includes("NL91"));
  assert.equal(out.redacted.split("[PERSON_NAME]").length - 1, 6);
});

test("with tokens, a long document's people are numbered over the whole document", async () => {
  const svc = service({ group: (names) => names.map(() => 1) });
  const out = await redacted(svc, { text: LONG, replacement: "token" });
  const group = svc.calls.filter((c) => c.url.endsWith("/v1/people/group"));
  assert.equal(group.length, 1);
  // One row per part the name is in, with that part's number for it
  // (rules-engine#247): the part's own grouping goes along.
  const parts = svc.redacts().map((c, i) => [i, c.body.text]).filter(([, t]) => t.includes("Bas Verhoeven")).map(([i]) => i);
  assert.ok(parts.length > 1);
  assert.deepEqual(group[0].body, { names: parts.map(() => "Bas Verhoeven"), parts, groups: parts.map(() => 1) });
  const tokens = out.redacted.match(/PERSON_NAME_[A-Z0-9]+[a-z]+/g);
  assert.equal(tokens.length, 6);
  assert.equal(new Set(tokens).size, 1, "one person, one token across the parts");
});

test("if the grouping call fails, names are labelled by exact text, still masked", async () => {
  const svc = service({ group: () => [1, 2, 3] }); // wrong length: malformed
  const out = await redacted(svc, { text: LONG, replacement: "token" });
  assert.ok(!out.redacted.includes("Bas Verhoeven"));
  assert.ok(Object.keys(out.tokens).some((t) => /^PERSON_NAME_[A-Z0-9]{4}$/.test(t)), "exact-text tokens, no letters");
});

// ── Restore after cloud ────────────────────────────────────────────────────

test("cloud tokens over many items merge into one mapping that restores every item", async () => {
  const texts = ["Bas Verhoeven belt.", "Mail van Bas Verhoeven: bas@example.nl", "Geen naam."];
  const c = context(texts.map((t) => ({ t })), (i) => cloud({ text: texts[i], replacement: "token", stableTokens: true }),
    { credentials: { apiKey: "k", baseUrl: "https://api.test", tokenKey: "a-token-key-of-16+chars" } });
  const [out] = await run(c);
  const merged = Object.assign({}, ...out.map((o) => o.json.tokens));
  const joined = out.map((o) => o.json.redacted).join(" | ");
  const r = context([{}], { operation: "restore", text: joined, tokens: merged, options: {} });
  const [[back]] = await run(r);
  assert.equal(back.json.restored, texts.join(" | "));
});
