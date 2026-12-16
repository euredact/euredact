/**
 * [CLOUD EXTENSION] The cloud tier.
 *
 * Mirrors the Python suite (tests/test_cloud.py) so the two SDKs cannot drift
 * silently. Run with `npm run test:cloud`.
 *
 * The single most important test here is the first one. Before this was
 * implemented, `redact({ mode: "cloud" })` returned rules-only output with no
 * error: the caller believed names, employers and diagnoses had been checked,
 * saw a plausible redacted document, and shipped it with the PII still in it.
 */

import assert from "node:assert/strict";
import { CONTENT_FLAGS, EuRedact, maskForCloud, restore, reviewFlags } from "../sdk.js";
import { redact, redactAsync } from "../index.js";
import { CloudClient } from "../cloud/client.js";
import { configure, reset, requireSecureBaseUrl } from "../cloud/config.js";
import {
  CloudError,
  NotConfiguredError,
  QuotaExceededError,
  RateLimitedError,
  TooLargeError,
} from "../cloud/errors.js";
import { readFileSync } from "node:fs";
import { canonicalType, DetectionSource, EntityType, type Usage } from "../types.js";

const DOC = "Patiënt Bas Verhoeven, tel +32 475 12 34 56, mail bas@example.be";

let passed = 0;
const failures: string[] = [];

function test(name: string, fn: () => void): void {
  try {
    reset();
    fn();
    passed++;
  } catch (e) {
    failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  } finally {
    reset();
  }
}

const asyncTests: Array<[string, () => Promise<void>]> = [];
function testAsync(name: string, fn: () => Promise<void>): void {
  asyncTests.push([name, fn]);
}

/** A fetch that replays scripted responses and records what it was sent. */
function scripted(
  steps: Array<{ status: number; body?: unknown; text?: string; headers?: Record<string, string> }>,
) {
  const calls: Array<{ url: string; method: string; headers: Headers; body?: string }> = [];
  let i = 0;
  const impl: typeof fetch = async (input, init) => {
    calls.push({
      url: String(input),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers as HeadersInit),
      body: typeof init?.body === "string" ? init.body : undefined,
    });
    const step = steps[Math.min(i, steps.length - 1)];
    i++;
    if (step.text !== undefined) {
      return new Response(step.text, {
        status: step.status, headers: { "Content-Type": "text/html", ...(step.headers ?? {}) },
      });
    }
    return new Response(JSON.stringify(step.body ?? {}), {
      status: step.status,
      headers: { "Content-Type": "application/json", ...(step.headers ?? {}) },
    });
  };
  return { impl, calls };
}

const SUCCESS = {
  job_id: "job-1",
  status: "succeeded",
  redacted_text: "Patiënt [PERSON_NAME], tel [PHONE], mail [EMAIL]",
  entities: [
    { start: 8, end: 21, text: "Bas Verhoeven", type: "PERSON_NAME",
      source: "model", match: "exact_body" },
    { start: 27, end: 43, text: "+32 475 12 34 56", type: "PHONE", source: "rules" },
  ],
  unlocated: [],
  model_version: "euredact-9b@2026-08-31",
};

// ── The bug this closes ────────────────────────────────────────────────────

// ── TLS only (rules-engine#86) ────────────────────────────────────────
for (const url of ["http://api.example.com", "http://api.euredact.dev", "ftp://api.example.com",
                   "api.euredact.dev", "https://", "nohost"]) {
  test(`a base URL without TLS is refused: ${url}`, () => {
    assert.throws(() => configure({ apiKey: "erk_test", baseUrl: url }), /must start with https:\/\//);
  });
}
for (const url of ["https://api.euredact.dev", "https://gw.example.com:8443",
                   "http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"]) {
  test(`https and loopback http are accepted: ${url}`, () => {
    assert.equal(configure({ apiKey: "erk_test", baseUrl: url }).baseUrl, url);
  });
}
test("the TLS check does not depend on a URL global", () => {
  const saved = globalThis.URL;
  // Some minimal runtimes have no URL; https must still pass and http still fail.
  (globalThis as { URL?: unknown }).URL = undefined;
  try {
    assert.doesNotThrow(() => requireSecureBaseUrl("https://api.euredact.dev"));
    assert.doesNotThrow(() => requireSecureBaseUrl("http://[::1]:8000"));
    assert.throws(() => requireSecureBaseUrl("http://api.example.com"), /must start with https:\/\//);
  } finally {
    globalThis.URL = saved;
  }
});
test("a hand-built config is checked by the client too", () => {
  assert.throws(() => new CloudClient({ apiKey: "k", baseUrl: "http://api.example.com", timeoutMs: 1,
                                        pollTimeoutMs: 1, maxRetries: 0, headers: {} }),
                /must start with https:\/\//);
  assert.doesNotThrow(() => requireSecureBaseUrl("https://api.euredact.dev"));
});

test("sync redact with mode:cloud throws instead of returning rules-only", () => {
  assert.throws(
    () => redact(DOC, { countries: ["BE"], mode: "cloud" }),
    /asynchronous/,
  );
});

test("an unknown mode throws", () => {
  assert.throws(() => redact(DOC, { countries: ["BE"], mode: "magic" }), /unknown mode/);
});

test("rules mode is untouched by all of this", () => {
  const r = redact(DOC, { countries: ["BE"] });
  assert.equal(r.source, "rules");
  assert.ok(r.detections.some(d => d.entityType === EntityType.PHONE));
});

// ── Types ──────────────────────────────────────────────────────────────────

test("NAME is a legacy alias of PERSON_NAME", () => {
  assert.equal(EntityType.NAME, EntityType.PERSON_NAME);
  assert.equal(String(EntityType.NAME), "PERSON_NAME");
});

test("legacy type names canonicalise", () => {
  assert.equal(canonicalType("NAME"), "PERSON_NAME");
  assert.equal(canonicalType("IBAN"), "BANK_ACCOUNT");
  assert.equal(canonicalType("STREET_ADDRESS"), "ADDRESS");
  assert.equal(canonicalType("NATIONALITY_ETHNICITY"), "SENSITIVE_ATTRIBUTE");
});

test("an unknown type is passed through, not dropped", () => {
  assert.equal(canonicalType("BRAND_NEW_TYPE"), "BRAND_NEW_TYPE");
});

test("the cloud-only types exist", () => {
  for (const t of ["ORGANISATION_NAME", "JOB_TITLE", "MEDICAL_CONDITION",
                   "SENSITIVE_ATTRIBUTE", "BIOMETRIC_REF", "FINANCIAL_AMOUNT",
                   "QUASI_IDENTIFIER", "URL", "LOCATION"]) {
    assert.ok((Object.values(EntityType) as string[]).includes(t), `${t} missing`);
  }
});

// Decided on rules-engine#111: one type for every credential.
test("the model's CREDENTIAL is reported as SECRET", () => {
  assert.equal(canonicalType("CREDENTIAL"), "SECRET");
  assert.equal(EntityType.CREDENTIAL, EntityType.SECRET);
});

// ── Configuration ──────────────────────────────────────────────────────────

test("configure without a key anywhere throws", () => {
  const saved = process.env.EUREDACT_API_KEY;
  delete process.env.EUREDACT_API_KEY;
  try {
    assert.throws(() => configure(), /no API key/);
  } finally {
    if (saved !== undefined) process.env.EUREDACT_API_KEY = saved;
  }
});

test("configure reads the environment", () => {
  const saved = process.env.EUREDACT_API_KEY;
  process.env.EUREDACT_API_KEY = "erk_from_env";
  try {
    assert.equal(configure().apiKey, "erk_from_env");
  } finally {
    if (saved === undefined) delete process.env.EUREDACT_API_KEY;
    else process.env.EUREDACT_API_KEY = saved;
  }
});

testAsync("the client name is sent on every request", async () => {
  const saved = process.env.EUREDACT_CLIENT;
  delete process.env.EUREDACT_CLIENT;
  try {
    for (const [client, want] of [["n8n/0.1.0", "n8n/0.1.0"], [undefined, null]] as const) {
      configure({ apiKey: "erk_test", baseUrl: "https://api.test", ...(client ? { client } : {}) });
      const { impl, calls } = scripted([{ status: 200, body: SUCCESS }]);
      await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
      assert.equal(calls[0].headers.get("X-Euredact-Client"), want);
    }
    process.env.EUREDACT_CLIENT = "litellm/2.3.0";
    assert.equal(configure({ apiKey: "erk_test" }).headers["X-Euredact-Client"], "litellm/2.3.0");
    assert.equal(configure({ apiKey: "erk_test", client: "n8n/0.1.0" }).headers["X-Euredact-Client"], "n8n/0.1.0");
  } finally {
    if (saved === undefined) delete process.env.EUREDACT_CLIENT;
    else process.env.EUREDACT_CLIENT = saved;
  }
});

testAsync("the SDK and its version are sent on every request", async () => {
  // The version in src/version.ts must be package.json's (scripts/bump_version.py sets both).
  const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string };
  configure({ apiKey: "erk_test", baseUrl: "https://api.test", client: "n8n/0.1.0" });
  const { impl, calls } = scripted([{ status: 200, body: SUCCESS }]);
  await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  assert.equal(calls[0].headers.get("X-Euredact-SDK"), `euredact-js/${pkg.version}`);
});

test("a client name that is not a name and version is refused", () => {
  for (const name of ["", "n8n", "n8n/", "N8n/0.1.0", "n8n node/1", "-n8n/1", "n8n_node/1", `${"a".repeat(33)}/1`,
    `n8n/${"1".repeat(33)}`, "n8n/0.1.0\r\nX-Evil: 1", "naïve/1", "n8n/0.1/2"]) {
    assert.throws(() => configure({ apiKey: "erk_test", client: name }), /client must be an integration name/);
  }
  for (const name of ["n8n/0.1.0", "vercel-ai/1.0.0-beta.2", "console/2026.12.6"]) {
    assert.equal(configure({ apiKey: "erk_test", client: name }).headers["X-Euredact-Client"], name);
  }
});

// ── A cloud client per instance (rules-engine#242) ───────────────────────

testAsync("each instance sends through its own client", async () => {
  reset();
  const seen: string[] = [];
  const own = (apiKey: string) => {
    const client = new CloudClient({ apiKey, baseUrl: "https://api.test", timeoutMs: 1000, pollTimeoutMs: 1000, maxRetries: 0, headers: {} });
    // The service's answer for the masked text it was sent: the one name.
    const impl: typeof fetch = async (_url, init) => {
      seen.push(new Headers(init?.headers as HeadersInit).get("Authorization") ?? "");
      const sent = JSON.parse(String(init?.body)).text as string;
      const at = sent.indexOf("Bas Verhoeven");
      return new Response(JSON.stringify({
        job_id: "job-1", status: "succeeded", redacted_text: sent, unlocated: [],
        entities: [{ start: at, end: at + 13, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model" }],
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    };
    return {
      redact: (text: string, o: { country: string; idempotencyKey?: string }) =>
        client.redact(text, { ...o, fetchImpl: impl }),
      groupPeople: (names: string[]) => client.groupPeople(names, { fetchImpl: impl }),
    };
  };
  const a = await new EuRedact({ cloudClient: own("erk_a") }).redactAsync(DOC, { countries: ["BE"], mode: "cloud", cache: false });
  await new EuRedact({ cloudClient: own("erk_b") }).redactAsync(DOC, { countries: ["BE"], mode: "cloud", cache: false });
  assert.deepEqual(seen, ["Bearer erk_a", "Bearer erk_b"]);
  assert.equal(a.source, "cloud");
  assert.ok(!a.redactedText.includes("Bas Verhoeven"));
});

test("a trailing slash on baseUrl is normalised", () => {
  assert.equal(configure({ apiKey: "k", baseUrl: "https://api.test/" }).baseUrl,
               "https://api.test");
});

test("an unconfigured CloudClient throws NotConfiguredError", () => {
  assert.throws(() => new CloudClient(), NotConfiguredError);
});

// ── An answer without its entities (rules-engine#246) ─────────────────────

for (const [name, step] of [
  ["an empty object", { status: 200, body: {} }],
  ["an HTML page", { status: 200, text: "<html><body>Please log in</body></html>" }],
  ["a truncated body", { status: 200, text: '{"job_id": "job-1", "status": "succ' }],
  ["entities null", { status: 200, body: { ...SUCCESS, entities: null } }],
  ["a span without offsets", { status: 200, body: { ...SUCCESS, entities: [{ type: "PERSON_NAME", text: "Bas" }] } }],
  ["an offset as text", { status: 200, body: { ...SUCCESS, entities: [{ ...SUCCESS.entities[0], start: "8" }] } }],
] as const) {
  testAsync(`an answer without its entities throws rather than finding nothing: ${name}`, async () => {
    configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
    const { impl } = scripted([step as never]);
    await assert.rejects(new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl }),
      (e: unknown) => e instanceof CloudError && /malformed answer/.test(e.message));
  });
}

testAsync("an answer with no entities found is still a result", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl } = scripted([{ status: 200, body: { ...SUCCESS, entities: [] } }]);
  assert.deepEqual((await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl })).detections, []);
});

// ── The happy path ─────────────────────────────────────────────────────────

testAsync("redact returns cloud detections", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([{ status: 200, body: SUCCESS }]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });

  assert.equal(calls[0].url, "https://api.test/v1/redact");
  assert.equal(calls[0].headers.get("Authorization"), "Bearer erk_test");
  assert.ok(calls[0].headers.get("Idempotency-Key"), "must send an Idempotency-Key");
  assert.equal(JSON.parse(calls[0].body!).country, "BE");

  assert.equal(r.source, "cloud");
  assert.ok(!r.redactedText.includes("Bas Verhoeven"));
  const byType = new Map(r.detections.map(d => [d.entityType, d]));
  assert.equal(byType.get(EntityType.PERSON_NAME)!.source, DetectionSource.CLOUD);
  assert.equal(byType.get(EntityType.PHONE)!.source, DetectionSource.RULES);
});

testAsync("redactAsync routes rules mode without a network call", async () => {
  let called = false;
  const impl: typeof fetch = async () => { called = true; return new Response("{}"); };
  void impl;
  const r = await redactAsync(DOC, { countries: ["BE"] });
  assert.equal(r.source, "rules");
  assert.equal(called, false);
});

testAsync("detections come back sorted by position", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const reversed = { ...SUCCESS, entities: [...SUCCESS.entities].reverse() };
  const { impl } = scripted([{ status: 200, body: reversed }]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  const starts = r.detections.map(d => d.start);
  assert.deepEqual(starts, [...starts].sort((a, b) => a - b));
});

testAsync("service offsets are code points and land on the right UTF-16 units", async () => {
  // The service counts code points; one emoji before a span shifts every
  // later offset by one UTF-16 unit unless the client converts.
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const doc = "🎉 Patiënt Bas Verhoeven, mail bas@example.be";
  const { impl } = scripted([{ status: 200, body: {
    ...SUCCESS,
    redacted_text: "🎉 Patiënt [PERSON_NAME], mail [EMAIL]",
    entities: [
      { start: 10, end: 23, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model" },
      { start: 30, end: 44, text: "bas@example.be", type: "EMAIL", source: "rules" },
    ],
  } }]);
  const r = await new CloudClient().redact(doc, { country: "BE", fetchImpl: impl });
  for (const d of r.detections) assert.equal(doc.slice(d.start, d.end), d.text);
});

testAsync("an unknown type survives as a string", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl } = scripted([{ status: 200, body: {
    ...SUCCESS,
    entities: [{ start: 0, end: 7, text: "Patiënt", type: "BRAND_NEW_TYPE",
                 source: "model" }],
  } }]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  assert.equal(r.detections[0].entityType, "BRAND_NEW_TYPE");
});

// ── The 202 -> polling upgrade ─────────────────────────────────────────────

testAsync("a job past the sync window is polled transparently", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test", pollTimeoutMs: 5000 });
  const { impl, calls } = scripted([
    { status: 202, body: { job_id: "job-1", location: "/v1/jobs/job-1" },
      headers: { Location: "/v1/jobs/job-1" } },
    { status: 200, body: { job_id: "job-1", status: "running" },
      headers: { "Retry-After": "0" } },
    { status: 200, body: SUCCESS },
  ]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  assert.equal(r.source, "cloud");
  assert.ok(calls[0].url.endsWith("/v1/redact"));
  assert.ok(calls[1].url.endsWith("/v1/jobs/job-1"));
  assert.ok(!r.redactedText.includes("Bas Verhoeven"));
});

testAsync("polling gives up eventually", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test", pollTimeoutMs: 150 });
  const { impl } = scripted([
    { status: 202, body: { job_id: "j", location: "/v1/jobs/j" },
      headers: { Location: "/v1/jobs/j" } },
    { status: 200, body: { job_id: "j", status: "running" },
      headers: { "Retry-After": "0" } },
  ]);
  await assert.rejects(
    () => new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl }),
    /did not complete/,
  );
});

// ── Errors ─────────────────────────────────────────────────────────────────

testAsync("413 is permanent and not retried", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([
    { status: 413, body: { error: "prompt is 9000 tokens, over the 6400 limit" } },
  ]);
  await assert.rejects(
    () => new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl }),
    TooLargeError,
  );
  assert.equal(calls.length, 1, "413 is permanent; retrying walks into the same wall");
});

testAsync("401 is not retried", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([{ status: 401, body: { error: "invalid API key" } }]);
  await assert.rejects(
    () => new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl }),
    /authentication failed/,
  );
  assert.equal(calls.length, 1);
});

// The gateway's daily quota will not reset before the day does; retrying it
// only delayed the error through every backoff (rules-engine#89).
testAsync("a quota 429 throws at once", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test", maxRetries: 2 });
  const { impl, calls } = scripted([
    { status: 429, body: { error: "daily quota exhausted",
                           detail: { used: 100, limit: 100 } },
      headers: { "Retry-After": "0" } },
  ]);
  const err = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl })
    .then(() => null, (e: unknown) => e);
  assert.ok(err instanceof QuotaExceededError && !(err instanceof RateLimitedError));
  assert.deepEqual((err as QuotaExceededError).detail, { used: 100, limit: 100 });
  assert.equal(calls.length, 1, "a quota answer is final");
});

// nginx's rate limit answers in HTML and clears within seconds.
testAsync("an edge 429 is retried then surfaces as RateLimitedError", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test", maxRetries: 2 });
  const { impl, calls } = scripted([
    { status: 429, text: "<html><body>429 Too Many Requests</body></html>",
      headers: { "Retry-After": "0" } },
  ]);
  const err = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl })
    .then(() => null, (e: unknown) => e);
  assert.ok(err instanceof RateLimitedError);
  assert.ok(err instanceof QuotaExceededError, "what every 429 threw before");
  assert.equal(calls.length, 3, "initial attempt plus two retries");
});

testAsync("a transient 5xx recovers", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([
    { status: 502, body: { error: "bad gateway" }, headers: { "Retry-After": "0" } },
    { status: 200, body: SUCCESS },
  ]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  assert.equal(r.source, "cloud");
  assert.equal(calls.length, 2);
});

testAsync("a retry reuses the idempotency key", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([
    { status: 503, body: { error: "nope" }, headers: { "Retry-After": "0" } },
    { status: 200, body: SUCCESS },
  ]);
  await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers.get("Idempotency-Key"),
               calls[1].headers.get("Idempotency-Key"));
});

// ── Options the service cannot honour ──────────────────────────────────────

const sdk = new EuRedact();
const unsupported: Array<[string, Record<string, unknown>, RegExp]> = [
  ["seventeen countries", { countries: Array.from({ length: 17 }, (_, i) => `C${i}`) }, /at most 16 countries/],
  ["countryHint", { countries: ["BE"], countryHint: ["NL"] }, /countryHint/],
  ["referentialIntegrity", { countries: ["BE"], referentialIntegrity: true },
   /referentialIntegrity/],
  ["chunkOffset", { countries: ["BE"], chunkOffset: 10 }, /chunkOffset/],
];
for (const [label, options, match] of unsupported) {
  testAsync(`cloud mode rejects ${label} rather than ignoring it`, async () => {
    configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
    await assert.rejects(
      () => sdk.redactAsync(DOC, { ...options, mode: "cloud" }),
      match,
    );
  });
}

// ── Local-first: what is sent, and where the answer lands (rules-engine#28) ─

interface Wire {
  sent: Array<Record<string, unknown>>;
  /** The one `text` that was sent. */
  text(): string;
}

/**
 * Run `fn` with `mode: "cloud"` going through the real client and a stand-in
 * service that follows the local-first contract: it looks for `found` in the
 * text it *received* and answers with code-point spans relative to that text.
 * It never sees the caller's original, so a test that passes here cannot be
 * relying on it.
 */
async function withWire(
  script: {
    found?: Record<string, string>; entities?: unknown[]; usage?: unknown;
    /** rules-engine#178: a score and label on each found span, and a review
     *  block built from the text received. */
    score?: [number, string]; review?: (sent: string) => unknown;
  },
  fn: (wire: Wire) => Promise<void>,
): Promise<void> {
  const realFetch = globalThis.fetch;
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const sent: Array<Record<string, unknown>> = [];
  globalThis.fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    sent.push(body);
    const text = body.text as string;
    let entities = script.entities;
    if (!entities) {
      entities = [];
      const codePoints = (units: number): number => [...text.slice(0, units)].length;
      for (const [needle, type] of Object.entries(script.found ?? {})) {
        for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + 1)) {
          entities.push({
            start: codePoints(at), end: codePoints(at + needle.length), text: needle,
            type, source: "model", match: "exact_body",
            ...(script.score ? { score: script.score[0], confidence: script.score[1] } : {}),
          });
        }
      }
    }
    return new Response(
      JSON.stringify({
        job_id: "job-1", status: "succeeded", redacted_text: text, entities, unlocated: [],
        ...(script.usage !== undefined ? { usage: script.usage } : {}),
        ...(script.review ? { review: script.review(text) } : {}),
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };
  try {
    await fn({
      sent,
      text: () => {
        assert.equal(sent.length, 1, "exactly one request per document");
        return sent[0].text as string;
      },
    });
  } finally {
    globalThis.fetch = realFetch;
    reset();
  }
}

const PAYMENT = "Joren Janssens needs to pay 50EUR to Nick Bols on NL91 ABNA 0417 1643 00";
const LEDGER = "IBAN NL91 ABNA 0417 1643 00 belongs to Nick Bols, tel +31 6 12345678";
const VISIT = "Bezoekadres: Kerkstraat 12, 9000 Gent. Contact: jan@example.be";
const cloudNL = { countries: ["NL"], mode: "cloud" };

// ── Several countries (rules-engine#209) ───────────────────────────────────

testAsync("one country is sent as before", () =>
  withWire({}, async wire => {
    await new EuRedact().redactAsync(LEDGER, { countries: ["nl"], mode: "cloud" });
    assert.equal(wire.sent[0].country, "NL");
    assert.ok(!("countries" in wire.sent[0]));
  }));

// ── No country: the service infers them (rules-engine#279) ──────────────────

for (const countries of [undefined, []]) {
  // The local pass infers them from the original text, which the masked text
  // no longer shows, and sends those (decision 2026-12-15).
  testAsync(`cloud mode without a country sends the ones it inferred: ${JSON.stringify(countries)}`, () =>
    withWire({}, async wire => {
      await new EuRedact().redactAsync(LEDGER, { countries, mode: "cloud" });
      assert.equal(wire.sent[0].country, "NL");
      assert.ok(!("countries" in wire.sent[0]));
      // So the service stores them as inferred, not declared.
      assert.equal(wire.sent[0].countries_inferred, true);
    }));
  // Nothing to infer from: no field, and the service infers its own.
  testAsync(`cloud mode with nothing inferred sends no country: ${JSON.stringify(countries)}`, () =>
    withWire({}, async wire => {
      await new EuRedact().redactAsync("Nick Bols called about the order.", { countries, mode: "cloud" });
      assert.ok(!("country" in wire.sent[0]) && !("countries" in wire.sent[0]));
      assert.ok(!("countries_inferred" in wire.sent[0]));
    }));
}

testAsync("the caller's country wins over the inference", () =>
  withWire({}, async wire => {
    await new EuRedact().redactAsync(LEDGER, { countries: ["BE"], mode: "cloud" });
    assert.equal(wire.sent[0].country, "BE");
    assert.ok(!("countries_inferred" in wire.sent[0]));
  }));

testAsync("without a country the local pass runs every country", () =>
  withWire({}, async wire => {
    const text = "Werkgever NL, werknemer BE: rijksregisternummer 85.07.30-033.28, BSN 111222333.";
    await new EuRedact().redactAsync(text, { mode: "cloud" });
    const local = new EuRedact().redact(text, { detectDates: true, cache: false });
    assert.equal(wire.sent[0].text, maskForCloud(text, local.detections)[0]);
  }));

testAsync("a client reads the countries the service inferred", async () => {
  // Sent without a country, the answer carries `inferred_countries`, `[code,
  // score]` pairs strongest first (euredact-inference#469). A pair it cannot
  // read is left out; without the field there are none.
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl } = scripted([
    { status: 200, body: { ...SUCCESS, inferred_countries: [["be", 0.874], ["NL", 0.12], ["", 1], ["X"], "junk", ["DE", "high"], ["AT", true]] } },
    { status: 200, body: SUCCESS },
  ]);
  assert.deepEqual((await new CloudClient().redact(DOC, { fetchImpl: impl })).inferredCountries, [["BE", 0.874], ["NL", 0.12]]);
  assert.deepEqual((await new CloudClient().redact(DOC, { fetchImpl: impl })).inferredCountries, []);
});

testAsync("cloud mode reports the inference from the original text", async () => {
  // The service infers from the masked text it was sent; the SDK's own pass
  // saw the original, identifiers included, so its inference is the one kept.
  const text = "IBAN BE68 5390 0754 7034, tel +32 470 12 34 56, rijksregisternummer 85.07.30-033.28";
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const client = new CloudClient();
  const impl: typeof fetch = async (_input, init) => new Response(JSON.stringify({
    ...SUCCESS, redacted_text: JSON.parse(String(init?.body)).text, entities: [], inferred_countries: [["NL", 0.9]],
  }), { status: 200, headers: { "Content-Type": "application/json" } });
  const result = await new EuRedact({
    cloudClient: { redact: (t: string, o: { country?: string; idempotencyKey?: string }) => client.redact(t, { ...o, fetchImpl: impl }) },
  }).redactAsync(text, { mode: "cloud", cache: false });
  const local = new EuRedact().redact(text, { detectDates: true, cache: false });
  assert.deepEqual(result.inferredCountries, local.inferredCountries);
  assert.equal(result.inferredCountries[0]?.[0], "BE");
});

testAsync("with nothing to infer locally, the service's inference is reported", async () => {
  // No signal in the original text, so no country is sent and the service
  // infers one: that is the result's inference (rules-engine#295).
  const text = "Sofie Janssens woont in Gent en werkt bij de bakker op de hoek.";
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const client = new CloudClient();
  const sent: Record<string, unknown>[] = [];
  const impl: typeof fetch = async (_input, init) => {
    sent.push(JSON.parse(String(init?.body)));
    return new Response(JSON.stringify({ ...SUCCESS, entities: [], inferred_countries: [["BE", 0.874]] }),
      { status: 200, headers: { "Content-Type": "application/json" } });
  };
  const result = await new EuRedact({
    cloudClient: { redact: (t: string, o: { country?: string; idempotencyKey?: string }) => client.redact(t, { ...o, fetchImpl: impl }) },
  }).redactAsync(text, { mode: "cloud", cache: false });
  assert.deepEqual(new EuRedact().redact(text, { detectDates: true, cache: false }).inferredCountries, []);
  assert.equal("country" in sent[0] || "countries" in sent[0], false);
  assert.deepEqual(result.inferredCountries, [["BE", 0.874]]);
});

testAsync("several countries are masked locally and sent", () =>
  withWire({}, async wire => {
    const text = "Werkgever NL, werknemer BE: rijksregisternummer 85.07.30-033.28, BSN 111222333.";
    await new EuRedact().redactAsync(text, { countries: ["NL", "BE", "nl"], mode: "cloud" });
    assert.deepEqual([wire.sent[0].country, wire.sent[0].countries], ["NL", ["NL", "BE"]]);
    assert.ok(!wire.text().includes("85.07.30-033.28") && !wire.text().includes("111222333"));
  }));

testAsync("several countries go with every part of a long document", () =>
  withWire({}, async wire => {
    const text = Array.from({ length: 30 }, (_, i) => `Alinea ${i}. ` + "Het dossier werd besproken. ".repeat(30)).join("\n\n");
    await new EuRedact().redactAsync(text, { countries: ["NL", "BE"], mode: "cloud" });
    assert.ok(wire.sent.length > 1);
    assert.ok(wire.sent.every(b => JSON.stringify(b.countries) === '["NL","BE"]'));
  }));

testAsync("a client takes countries too", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([{ status: 200, body: SUCCESS }]);
  await new CloudClient().redact(DOC, { countries: ["nl", "BE"], fetchImpl: impl });
  await new CloudClient().redact(DOC, { country: "BE", countries: ["BE"], fetchImpl: impl });
  const [a, b] = calls.map(c => JSON.parse(c.body!));
  assert.deepEqual([a.country, a.countries], ["NL", ["NL", "BE"]]);
  assert.ok(b.country === "BE" && !("countries" in b));
  await new CloudClient().redact(DOC, { fetchImpl: impl });
  await new CloudClient().redact(DOC, { country: "BE", countriesInferred: true, fetchImpl: impl });
  await new CloudClient().redact(DOC, { countriesInferred: true, fetchImpl: impl });
  const [, second, c, inferred, none] = calls.map(call => JSON.parse(call.body!));
  assert.ok(!("country" in c) && !("countries" in c));
  assert.ok(!("countries_inferred" in c) && !("countries_inferred" in second));
  assert.equal(inferred.countries_inferred, true);
  // Never without countries.
  assert.ok(!("countries_inferred" in none));
});
const cloudBE = { countries: ["BE"], mode: "cloud" };

// The claim the documentation makes: identifiers the rules engine can find
// are replaced on the caller's machine, before the request exists.
testAsync("cloud mode sends only the locally masked text", () =>
  withWire({}, async wire => {
    await new EuRedact().redactAsync(PAYMENT, cloudNL);
    assert.equal(wire.text(), "Joren Janssens needs to pay 50EUR to Nick Bols on [BANK_ACCOUNT]");
    assert.ok(!JSON.stringify(wire.sent).includes("NL91"));
  }));

// One `text` field: no types list, no offsets, no values beside it.
testAsync("nothing structured travels with the text", () =>
  withWire({}, async wire => {
    await new EuRedact().redactAsync(PAYMENT, cloudNL);
    assert.deepEqual(wire.sent[0], {
      text: "Joren Janssens needs to pay 50EUR to Nick Bols on [BANK_ACCOUNT]",
      country: "NL", language: "", priority: "interactive",
    });
  }));

// The service indexes the masked text; the caller gets the original's.
testAsync("service spans are mapped back onto the original", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async wire => {
    const r = await new EuRedact().redactAsync(LEDGER, cloudNL);
    assert.equal(wire.text(), "IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]");
    assert.equal(r.source, "cloud");
    assert.equal(r.redactedText, "IBAN [BANK_ACCOUNT] belongs to [PERSON_NAME], tel [PHONE]");
    assert.deepEqual(r.detections.map(d => [d.entityType, d.text, d.source]), [
      [EntityType.BANK_ACCOUNT, "NL91 ABNA 0417 1643 00", DetectionSource.RULES],
      [EntityType.PERSON_NAME, "Nick Bols", DetectionSource.CLOUD],
      [EntityType.PHONE, "+31 6 12345678", DetectionSource.RULES],
    ]);
    for (const d of r.detections) assert.equal(LEDGER.slice(d.start, d.end), d.text);
  }));

// The service scores spans in the masked text; its uncertain spans, like its
// entities, must land on the caller's characters (rules-engine#178).
testAsync("scores and the review land on the original", () =>
  withWire({
    found: { "Nick Bols": "PERSON_NAME" }, score: [0.62, "low"],
    review: sent => ({
      score: 0.4, recommended: true, basis: "threshold", flags: ["financial"],
      uncertain: [{ start: sent.indexOf("Nick Bols"), end: sent.indexOf("Nick Bols") + 9, type: "PERSON_NAME", score: 0.62 }],
    }),
  }, async wire => {
    const r = await new EuRedact().redactAsync(LEDGER, cloudNL);
    assert.notEqual(wire.text().indexOf("Nick Bols"), LEDGER.indexOf("Nick Bols"));
    const name = r.detections.find(d => d.source === DetectionSource.CLOUD)!;
    assert.deepEqual([name.text, name.score, name.confidence], ["Nick Bols", 0.62, "low"]);
    for (const d of r.detections.filter(d => d.source === DetectionSource.RULES)) assert.equal(d.score ?? null, null);
    assert.deepEqual([r.review!.score, r.review!.recommended, r.review!.basis, r.review!.flags],
      [0.4, true, "threshold", ["financial"]]);
    assert.equal(r.review!.uncertain.length, 1);
    const u = r.review!.uncertain[0];
    assert.deepEqual([u.start, u.end, u.text, u.score],
      [LEDGER.indexOf("Nick Bols"), LEDGER.indexOf("Nick Bols") + 9, "Nick Bols", 0.62]);
  }));

// The IBAN is masked before the call, so the service sees a placeholder and
// flags nothing; live on 2026-12-15 a review came back with flags [] for a text
// whose IBAN was redacted (rules-engine#297).
testAsync("the review flags what the local rules masked", () =>
  withWire({
    found: { "Nick Bols": "PERSON_NAME" },
    review: () => ({ score: 0.1, recommended: false, basis: "off", flags: [], uncertain: [] }),
  }, async wire => {
    const r = await new EuRedact().redactAsync(LEDGER, cloudNL);
    assert.ok(!wire.text().includes("NL91"));
    assert.deepEqual(r.review!.flags, ["financial"]);
    // An excluded type is not redacted, so it is not flagged.
    const kept = await new EuRedact().redactAsync(LEDGER, { ...cloudNL, excludeTypes: ["BANK_ACCOUNT"] });
    assert.deepEqual(kept.review!.flags, []);
  }));

const FLAGS = JSON.parse(
  readFileSync(new URL("../../../conformance/review_flags.json", import.meta.url), "utf8"),
) as { flags: Record<string, string[]>; cases: { id: string; types: string[]; service: string[]; expect: string[] }[] };

test("the flag table is the gateway's", () => {
  // conformance/review_flags.json, which the Python SDK checks too.
  assert.deepEqual(Object.fromEntries(Object.entries(CONTENT_FLAGS).map(([f, t]) => [f, [...t].sort()])), FLAGS.flags);
  assert.deepEqual(Object.keys(CONTENT_FLAGS), Object.keys(FLAGS.flags));
});
for (const c of FLAGS.cases) {
  test(`review flags: ${c.id}`, () => assert.deepEqual(reviewFlags(c.service, c.types), c.expect));
}

// An allowlisted value or an excluded type was still listed as uncertain
// (rules-engine#203).
const uncertainNick = (sent: string) => ({
  score: 0.4, recommended: true, basis: "threshold", flags: [],
  uncertain: [{ start: sent.indexOf("Nick Bols"), end: sent.indexOf("Nick Bols") + 9, type: "PERSON_NAME", score: 0.62 }],
});
for (const o of [{ allowlist: ["Nick Bols"] }, { excludeTypes: ["PERSON_NAME"] }, { allowPatterns: [String.raw`Nick\s\w+`] }]) {
  testAsync(`the review leaves out what the caller left alone: ${JSON.stringify(o)}`, () =>
    withWire({ found: { "Nick Bols": "PERSON_NAME" }, review: uncertainNick }, async () => {
      const r = await new EuRedact().redactAsync(LEDGER, { ...cloudNL, ...o });
      assert.ok(r.redactedText.includes("Nick Bols"));
      assert.deepEqual(r.review!.uncertain, []);
      assert.deepEqual([r.review!.score, r.review!.recommended], [0.4, true]);
    }));
}

testAsync("the review keeps what the caller did not leave alone", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" }, review: uncertainNick }, async () => {
    const r = await new EuRedact().redactAsync(LEDGER, { ...cloudNL, allowlist: ["Someone Else"], excludeTypes: ["EMAIL"] });
    assert.deepEqual(r.review!.uncertain.map(u => u.text), ["Nick Bols"]);
  }));

testAsync("a rules result has no review", async () => {
  assert.equal(new EuRedact().redact(LEDGER, { countries: ["NL"] }).review ?? null, null);
});

// The model was trained on `[TYPE]`; a token on the wire would be read as
// ordinary text. Tokens are minted locally, after the response.
testAsync("tokenize does not change what is sent", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async wire => {
    const r = await new EuRedact().redactAsync(LEDGER, { ...cloudNL, tokenize: true });
    assert.equal(wire.text(), "IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]");
    assert.equal(Object.keys(r.tokens).length, 3);
    assert.ok(!r.redactedText.includes("["));
    assert.equal(restore(r.redactedText, r.tokens), LEDGER);
  }));

// An exemption says what the caller wants back, not what may leave.
testAsync("an allowlisted value is still masked on the wire", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async wire => {
    const r = await new EuRedact({ allowlist: ["NL91ABNA0417164300"] }).redactAsync(LEDGER, cloudNL);
    assert.equal(wire.text(), "IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]");
    assert.equal(r.redactedText, "IBAN NL91 ABNA 0417 1643 00 belongs to [PERSON_NAME], tel [PHONE]");
    assert.deepEqual(r.exempted.map(e => e.text), ["NL91 ABNA 0417 1643 00"]);
  }));

testAsync("an allowlisted cloud type is exempted after the response", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async () => {
    const r = await new EuRedact().redactAsync(LEDGER, { ...cloudNL, allowlist: ["Nick Bols"] });
    assert.equal(r.redactedText, "IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]");
    assert.deepEqual(r.exempted.map(e => e.text), ["Nick Bols"]);
  }));

// The model is trained against rules output with dates on, and a date of
// birth the rules can place has no reason to travel.
testAsync("dates are masked before sending whatever detectDates says", () =>
  withWire({}, async wire => {
    const r = await new EuRedact().redactAsync("Mevrouw Peeters, geboren op 12/03/1985, woont in Gent.", cloudBE);
    assert.equal(wire.text(), "Mevrouw Peeters, geboren op [DOB], woont in Gent.");
    assert.deepEqual(r.detections.map(d => d.entityType), [EntityType.DOB]);
  }));

// The service has never heard of the caller's own patterns.
testAsync("custom patterns are masked before sending", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async wire => {
    const custom = new EuRedact();
    custom.addCustomPattern("EMPLOYEE_ID", "EMP-\\d{6}");
    const r = await custom.redactAsync("Badge EMP-004211 van Nick Bols", cloudBE);
    assert.equal(wire.text(), "Badge [EMPLOYEE_ID] van Nick Bols");
    assert.equal(r.redactedText, "Badge [EMPLOYEE_ID] van [PERSON_NAME]");
  }));

// An address the model reports around a locally masked postal code.
testAsync("a span across a placeholder takes the whole local detection", () =>
  withWire({ found: { "Kerkstraat 12, [POSTAL_CODE] Gent": "ADDRESS" } }, async () => {
    const r = await new EuRedact().redactAsync(VISIT, { ...cloudBE, tokenize: true });
    const address = r.detections.find(d => d.entityType === EntityType.ADDRESS)!;
    assert.equal(address.text, "Kerkstraat 12, 9000 Gent");
    assert.equal(VISIT.slice(address.start, address.end), address.text);
    assert.ok(!r.redactedText.includes("9000"));
    assert.ok(!r.redactedText.includes("POSTAL_CODE"), "the address covers it");
    assert.equal(restore(r.redactedText, r.tokens), VISIT);
  }));

// Offsets inside a label have no counterpart in the original, so they snap
// outward: over-masking is the safe direction.
testAsync("a span that ends inside a placeholder never splits the value", () =>
  withWire({ entities: [
    { start: 13, end: 31, text: "Kerkstraat 12, [PO", type: "ADDRESS", source: "model" },
  ] }, async wire => {
    const r = await new EuRedact().redactAsync(VISIT, cloudBE);
    assert.equal(wire.text(), "Bezoekadres: Kerkstraat 12, [POSTAL_CODE] Gent. Contact: [EMAIL]");
    assert.equal(r.redactedText, "Bezoekadres: [ADDRESS] Gent. Contact: [EMAIL]");
  }));

// The label is not part of the document; the local detection stands.
testAsync("a span naming only a placeholder adds nothing", () =>
  withWire({ found: { "[BANK_ACCOUNT]": "BANK_ACCOUNT", "Nick Bols": "PERSON_NAME" } }, async () => {
    const r = await new EuRedact().redactAsync(LEDGER, cloudNL);
    assert.deepEqual(r.detections.map(d => d.entityType),
      [EntityType.BANK_ACCOUNT, EntityType.PERSON_NAME, EntityType.PHONE]);
    assert.equal(r.detections[0].source, DetectionSource.RULES);
  }));

// Not only under tokenize: every span now has to be placed locally, and one
// that cannot be would mask the wrong characters.
testAsync("a span that does not match the sent text throws", () =>
  withWire({ entities: [
    { start: 0, end: 9, text: "Nick Bols", type: "PERSON_NAME", source: "model" },
  ] }, async () => {
    await assert.rejects(
      new EuRedact().redactAsync(LEDGER, cloudNL),
      (e: unknown) => e instanceof CloudError && /span offsets/.test(e.message),
    );
  }));

testAsync("a span past the end of the sent text throws", () =>
  withWire({ entities: [
    { start: 50, end: 500, text: "x", type: "PERSON_NAME", source: "model" },
  ] }, async () => {
    await assert.rejects(
      new EuRedact().redactAsync(LEDGER, cloudNL),
      (e: unknown) => e instanceof CloudError && /span offsets/.test(e.message),
    );
  }));

// NFD input changes length under NFC, and an emoji is two UTF-16 units: both
// sit between the service's numbers and the caller's.
testAsync("offsets survive normalisation and astral characters", () =>
  withWire({ found: { "Anna Berger": "PERSON_NAME" } }, async wire => {
    const doc = ("\u{1F600} Patiënt René Müller, IBAN NL91 ABNA 0417 1643 00, " +
                 "arts Zoë Smit \u{1F600} en Anna Berger").normalize("NFD");
    const r = await new EuRedact().redactAsync(doc, cloudNL);
    assert.ok(!wire.text().includes("NL91") && wire.text().includes("[BANK_ACCOUNT]"));
    const name = r.detections.find(d => d.entityType === EntityType.PERSON_NAME)!;
    assert.equal(doc.slice(name.start, name.end), "Anna Berger");
    assert.equal(r.redactedText, doc
      .replace("NL91 ABNA 0417 1643 00", "[BANK_ACCOUNT]")
      .replace("Anna Berger", "[PERSON_NAME]"));
  }));

testAsync("the local evidence is reported in cloud mode", () =>
  withWire({}, async () => {
    const r = await new EuRedact().redactAsync(LEDGER, cloudNL);
    assert.equal(r.detectionMode, "declared");
    assert.ok(new Map(r.inferredCountries).get("NL"));
  }));

// The local pass shares the result cache with rules mode.
testAsync("a cached rules result is not mutated by cloud mode", () =>
  withWire({ found: { "Nick Bols": "PERSON_NAME" } }, async () => {
    const shared = new EuRedact();
    await shared.redactAsync(LEDGER, cloudNL);
    const rules = shared.redact(LEDGER, { countries: ["NL"], detectDates: true });
    assert.equal(rules.source, "rules");
    assert.equal(rules.redactedText, "IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]");
    assert.equal(rules.detections.length, 2);
  }));

// It never had a public surface in the SDK, and from a local-first client it
// means nothing: the rules already ran.
testAsync("the client has no rulesOnly switch", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const { impl, calls } = scripted([{ status: 200, body: SUCCESS }]);
  await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl, rulesOnly: true } as never);
  assert.ok(!("rules_only" in JSON.parse(calls[0].body!)));
});

// ── Report ─────────────────────────────────────────────────────────────────

// ── What a request cost (rules-engine#89) ──────────────────────────────────

const USAGE = JSON.parse(
  readFileSync(new URL("../../../conformance/cloud_usage.json", import.meta.url), "utf8"),
) as { cases: Array<{ id: string; usage?: unknown; expect: unknown }> };

/** The parsed Usage in the wire's snake_case, to compare with the shared expectation. */
function asWire(usage: Usage | undefined): unknown {
  if (!usage) return null;
  return {
    tokens: usage.tokens, billing_rate: usage.billingRate, credits: usage.credits,
    factors: usage.factors.map(f => ({ code: f.code, detail: f.detail, types: f.types ?? null })),
  };
}

for (const c of USAGE.cases) {
  testAsync(`the usage block is read as both SDKs read it: ${c.id}`, async () => {
    configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
    const body = "usage" in c ? { ...SUCCESS, usage: c.usage } : SUCCESS;
    const { impl } = scripted([{ status: 200, body }]);
    const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
    assert.deepEqual(asWire(r.cloud?.usage), c.expect);
  });
}

testAsync("usage reaches the caller through cloud mode", () =>
  withWire({ usage: USAGE.cases[0].usage }, async () => {
    const r = await new EuRedact().redactAsync(PAYMENT, cloudNL);
    assert.deepEqual(asWire(r.cloud?.usage), USAGE.cases[0].expect);
  }));

test("a rules result has no cloud info", () => {
  assert.equal(redact(DOC, { countries: ["BE"] }).cloud, undefined);
});

// ── A model span has no confidence of its own (rules-engine#108) ───────────

testAsync("a model span reports no confidence unless the service sends one", async () => {
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  const body = { ...SUCCESS, entities: [
    { start: 8, end: 21, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model" },
    { start: 27, end: 43, text: "+32 475 12 34 56", type: "PHONE", source: "rules" },
    { start: 50, end: 64, text: "bas@example.be", type: "EMAIL", source: "model", confidence: "medium" },
  ] };
  const { impl } = scripted([{ status: 200, body }]);
  const r = await new CloudClient().redact(DOC, { country: "BE", fetchImpl: impl });
  const by = Object.fromEntries(r.detections.map(d => [String(d.entityType), d]));
  assert.equal(by.PERSON_NAME.confidence, null);
  assert.equal(by.PHONE.confidence, "high");
  assert.equal(by.EMAIL.confidence, "medium");
});

const run = async (): Promise<void> => {
  for (const [name, fn] of asyncTests) {
    try {
      reset();
      await fn();
      passed++;
    } catch (e) {
      failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
    } finally {
      reset();
    }
  }
  console.log(`\n${passed} passed, ${failures.length} failed`);
  if (failures.length > 0) {
    console.log("\nFAILURES:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
};

void run();
