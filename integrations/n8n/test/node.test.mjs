// The built node (dist/), run the way n8n runs it: an execute() context with
// input items, parameters, a credential and n8n's request helper. The helper
// is a scripted euRedact service, so nothing here touches the network.

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const { Euredact } = require("../dist/nodes/Euredact/Euredact.node.js");
const { EuredactApi } = require("../dist/credentials/EuredactApi.credentials.js");
const pkg = require("../package.json");

const DOC = "Bas Verhoeven, IBAN NL91 ABNA 0417 1643 00, mail bas@example.nl";
const KEY = "test-token-key-0123456789";

/** A scripted service: finds "Bas Verhoeven" in whatever text it is sent. */
function service({ status = 200, first = null } = {}) {
  const calls = [];
  const handler = async (credential, options) => {
    calls.push({ credential, ...options });
    if (first && calls.length === 1) return first;
    if (options.url.endsWith("/v1/people/group")) {
      return { statusCode: 200, headers: {}, body: { entity: options.body.names.map((_, i) => i + 1) } };
    }
    const text = options.method === "GET" ? calls[0].body.text : options.body.text;
    const at = text.indexOf("Bas Verhoeven");
    const entities = at < 0 ? [] : [{ start: at, end: at + 13, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model", entity: 1 }];
    return { statusCode: status, headers: {}, body: { job_id: "job-1", status: "succeeded", redacted_text: text, entities, unlocated: [] } };
  };
  return { calls, handler };
}

function context(items, params, { credentials = { apiKey: "erk_test", baseUrl: "https://api.test", tokenKey: "" }, svc = service(), continueOnFail = false } = {}) {
  return {
    svc,
    ctx: {
      getInputData: () => items.map((json) => ({ json })),
      getNodeParameter: (name, i, fallback) => {
        const value = typeof params === "function" ? params(i)[name] : params[name];
        return value === undefined ? fallback : value;
      },
      getCredentials: async () => {
        if (!credentials) throw new Error("Node does not have any credentials set");
        return credentials;
      },
      continueOnFail: () => continueOnFail,
      getNode: () => ({ id: "1", name: "euRedact", type: "n8n-nodes-euredact.euredact", typeVersion: 1, position: [0, 0], parameters: {} }),
      helpers: { httpRequestWithAuthentication: svc.handler },
    },
  };
}

const run = (c) => new Euredact().execute.call(c.ctx);

test("redact with local rules replaces values by their type and keeps the item's fields", async () => {
  const c = context([{ id: 7, body: DOC }], { operation: "redact", text: DOC, mode: "rules", countries: "NL", replacement: "label", options: {} });
  const [[out]] = await run(c);
  assert.equal(out.json.id, 7);
  assert.equal(out.json.redacted, "Bas Verhoeven, IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.deepEqual(out.pairedItem, { item: 0 });
  assert.equal(c.svc.calls.length, 0, "local rules send nothing");
});

test("detect lists the detections as plain JSON", async () => {
  const c = context([{}], { operation: "detect", text: DOC, mode: "rules", countries: "", options: { outputField: "pii" } });
  const [[out]] = await run(c);
  assert.deepEqual(out.json.pii.map((d) => [d.type, d.text]), [["BANK_ACCOUNT", "NL91 ABNA 0417 1643 00"], ["EMAIL", "bas@example.nl"]]);
  assert.ok(out.json.pii.every((d) => typeof d.start === "number" && typeof d.rule === "string"));
});

test("mask and partial write the masking styles", async () => {
  for (const [replacement, want] of [["mask", "IBAN **** **** **** **** **"], ["partial", "IBAN **** **** **** **43 00"]]) {
    const c = context([{}], { operation: "redact", text: "IBAN NL91 ABNA 0417 1643 00", mode: "rules", countries: "NL", replacement, options: {} });
    const [[out]] = await run(c);
    assert.equal(out.json.redacted, want);
  }
});

test("reversible tokens round-trip through Restore", async () => {
  const c = context([{}], { operation: "redact", text: DOC, mode: "rules", countries: "NL", replacement: "token", stableTokens: false, options: {} });
  const [[red]] = await run(c);
  assert.ok(!red.json.redacted.includes("bas@example.nl"));
  const reply = `Answer to ${red.json.redacted}`;
  const r = context([red.json], { operation: "restore", text: reply, tokens: red.json.tokens, options: {} });
  const [[back]] = await run(r);
  assert.equal(back.json.restored, `Answer to ${DOC}`);
  // The mapping as JSON text, as an expression may hand it over.
  const s = context([red.json], { operation: "restore", text: reply, tokens: JSON.stringify(red.json.tokens), options: {} });
  assert.equal((await run(s))[0][0].json.restored, `Answer to ${DOC}`);
});

test("same token in every item needs the credential's token key, and is stable", async () => {
  const params = { operation: "redact", text: "mail bas@example.nl", mode: "rules", countries: "NL", replacement: "token", stableTokens: true, options: {} };
  const c = context([{}, {}], params, { credentials: { apiKey: "", baseUrl: "", tokenKey: KEY } });
  const [[a, b]] = await run(c);
  assert.equal(a.json.redacted, b.json.redacted);
  assert.match(a.json.redacted, /^mail EMAIL_[A-Z0-9]{12}$/);
  const none = context([{}], params, { credentials: { apiKey: "", baseUrl: "", tokenKey: "" } });
  await assert.rejects(run(none), /token key/);
});

test("cloud mode sends only the masked text, through the credential, and says who is calling", async () => {
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", countries: "nl", replacement: "label", options: {} });
  const [[out]] = await run(c);
  assert.equal(out.json.redacted, "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]");
  const [call] = c.svc.calls;
  assert.equal(call.credential, "euredactApi");
  assert.equal(call.url, "https://api.test/v1/redact");
  assert.equal(call.body.country, "NL");
  assert.ok(!call.body.text.includes("NL91") && !call.body.text.includes("bas@example.nl"));
  assert.equal(call.headers["X-Euredact-Client"], `n8n/${pkg.version}`);
  assert.match(call.headers["X-Euredact-SDK"], /^euredact-js\/\d+\.\d+\.\d+$/);
  assert.ok(call.headers["Idempotency-Key"]);
  assert.equal(call.headers.Authorization, undefined, "n8n adds the key from the credential");
});

test("cloud tokens restore model detections too", async () => {
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "token", stableTokens: false, options: {} });
  const [[red]] = await run(c);
  assert.match(red.json.redacted, /^PERSON_NAME_[A-Z0-9]{4}a, IBAN BANK_ACCOUNT_[A-Z0-9]{4}, mail EMAIL_[A-Z0-9]{4}$/);
  const r = context([red.json], { operation: "restore", text: red.json.redacted, tokens: red.json.tokens, options: {} });
  assert.equal((await run(r))[0][0].json.restored, DOC);
});

test("a job that outlives the sync window is polled", async () => {
  const svc = service({ first: { statusCode: 202, headers: { location: "/v1/jobs/job-1" }, body: { job_id: "job-1" } } });
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} }, { svc });
  const [[out]] = await run(c);
  assert.equal(out.json.redacted, "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.deepEqual(svc.calls.map((x) => [x.method, x.url]), [["POST", "https://api.test/v1/redact"], ["GET", "https://api.test/v1/jobs/job-1"]]);
});

test("a rate limit is retried, honouring Retry-After", async () => {
  const svc = service({ first: { statusCode: 429, headers: { "retry-after": "0" }, body: { error: "slow down" } } });
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} }, { svc });
  const [[out]] = await run(c);
  assert.equal(out.json.redacted, "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.equal(svc.calls.length, 2);
  assert.equal(svc.calls[0].headers["Idempotency-Key"], svc.calls[1].headers["Idempotency-Key"]);
});

test("an error from the service is a NodeApiError, or the item's error with continue on fail", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} };
  const svc = () => service({ first: { statusCode: 401, headers: {}, body: { error: "invalid API key" } } });
  await assert.rejects(run(context([{}], params, { svc: svc() })), (e) =>
    e.constructor.name === "NodeApiError" && e.message === "The euRedact API key was not accepted"
    && /'API Key' in the euRedact credential/.test(e.description));
  const [[out]] = await run(context([{}], params, { svc: svc(), continueOnFail: true }));
  assert.equal(out.json.error, "The euRedact API key was not accepted");
});

test("every item is processed, in order, and a bad one fails alone with continue on fail", async () => {
  const texts = ["mail a@example.nl", "Bas Verhoeven belt", "mail c@example.nl"];
  const c = context(texts.map((t) => ({ t })), (i) => ({ operation: "redact", text: texts[i], mode: "cloud", countries: i === 1 ? "" : "NL", replacement: "label", options: {} }), { continueOnFail: true });
  const [out] = await run(c);
  assert.deepEqual(out.map((o) => o.json.redacted ?? o.json.error), ["mail [EMAIL]", "Cloud mode needs exactly one of 'Countries'", "mail [EMAIL]"]);
  assert.deepEqual(out.map((o) => o.pairedItem.item), [0, 1, 2]);
});

test("cloud mode refuses a plain-http base URL and a job on another host", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} };
  await assert.rejects(run(context([{}], params, { credentials: { apiKey: "k", baseUrl: "http://gw.example.com", tokenKey: "" } })), /https/);
  const svc = service({ first: { statusCode: 202, headers: { location: "https://elsewhere.example/v1/jobs/1" }, body: {} } });
  await assert.rejects(run(context([{}], params, { svc })), /not on https:\/\/api\.test/);
});

test("cloud mode without a credential says so", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} };
  await assert.rejects(run(context([{}], params, { credentials: null })), /needs a euRedact credential/);
});

test("restore without a mapping says where to map it from", async () => {
  const c = context([{ output: "Hi PERSON_NAME_K7Q2a" }], { operation: "restore", text: "Hi PERSON_NAME_K7Q2a", tokens: undefined, options: {} });
  await assert.rejects(run(c), (e) => e.message === "'Tokens' is empty" && /\$\('Redact'\)\.item\.json\.tokens/.test(e.description));
});

test("countries come from the list, or an expression, and GB and GR mean UK and EL", async () => {
  const desc = new Euredact().description;
  const countries = desc.properties.find((p) => p.name === "countries");
  assert.equal(countries.type, "multiOptions");
  assert.equal(countries.options.length, 31);
  assert.ok(countries.options.some((o) => o.name === "Greece (EL)" && o.value === "EL"));
  for (const value of [["UK"], "GB", ["gb"]]) {
    const c = context([{}], { operation: "redact", text: "Ring 020 7946 0958", mode: "cloud", countries: value, replacement: "label", options: {} });
    await run(c);
    assert.equal(c.svc.calls[0].body.country, "UK");
  }
});

test("items may differ in mode", async () => {
  const texts = ["mail a@example.nl", "Bas Verhoeven belt"];
  const c = context(texts.map((t) => ({ t })), (i) => ({ operation: "redact", text: texts[i], mode: i === 0 ? "rules" : "cloud", countries: ["NL"], replacement: "label", options: {} }));
  const [out] = await run(c);
  assert.deepEqual(out.map((o) => o.json.redacted), ["mail [EMAIL]", "[PERSON_NAME] belt"]);
  assert.equal(c.svc.calls.length, 1, "only the cloud item is sent");
});

test("entity types are listed by readable names", () => {
  const options = new Euredact().description.properties.find((p) => p.name === "options").options;
  const types = options.find((o) => o.name === "excludeTypes").options;
  const byValue = Object.fromEntries(types.map((t) => [t.value, t.name]));
  assert.equal(byValue.BANK_ACCOUNT, "Bank Account");
  assert.equal(byValue.IPV6_ADDRESS, "IPv6 Address");
  assert.equal(byValue.DOB, "Date of Birth");
  assert.deepEqual(types.map((t) => t.name), [...types.map((t) => t.name)].sort((a, b) => a.localeCompare(b)));
});

test("the service's refusals read as what happened and what to do", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", countries: "NL", replacement: "label", options: {} };
  const cases = [
    [{ statusCode: 402, headers: {}, body: { error: "no credit" } }, "The euRedact account has no credit left"],
    [{ statusCode: 429, headers: {}, body: { error: "daily quota", detail: { used: 100, limit: 100 } } }, "The euRedact account's daily quota is used up"],
    [{ statusCode: 413, headers: {}, body: { error: "input too large" } }, "The 'Text' is too long for one euRedact request"],
  ];
  for (const [first, message] of cases) {
    const [[out]] = await run(context([{}], params, { svc: service({ first }), continueOnFail: true }));
    assert.equal(out.json.error, message);
  }
});

test("the credential sends the key as a bearer token and tests it against /v1/account", () => {
  const cred = new EuredactApi();
  assert.equal(cred.name, "euredactApi");
  assert.equal(cred.authenticate.properties.headers.Authorization, "=Bearer {{$credentials.apiKey}}");
  assert.equal(cred.test.request.url, "/v1/account");
});

test("a long document's people go to the grouping with each part's numbers", async () => {
  // Two parts of under 12,000 characters each, the name in both
  // (rules-engine#247): one row per (part, name), with the part's number.
  const filler = "Het dossier werd besproken en de stappen werden vastgelegd. ".repeat(180);
  const text = `Bas Verhoeven belde. ${filler}\n\n${filler}Bas Verhoeven tekende.`;
  const c = context([{}], { operation: "redact", text, mode: "cloud", countries: "NL", replacement: "token", options: {} });
  const [[out]] = await run(c);
  const group = c.svc.calls.filter((call) => call.url.endsWith("/v1/people/group"));
  assert.equal(c.svc.calls.filter((call) => call.url.endsWith("/v1/redact")).length, 2);
  assert.deepEqual(group.map((call) => call.body), [{ names: ["Bas Verhoeven", "Bas Verhoeven"], parts: [0, 1], groups: [1, 1] }]);
  assert.ok(!out.json.redacted.includes("Bas Verhoeven"));
});

test("Restore given the Redact output names a person in full where the reply changed the sentence", async () => {
  // rules-engine#248: one person in two forms, named by the service.
  const text = "Bas Verhoeven belde. Verhoeven komt dinsdag.";
  const svc = {
    calls: [],
    handler: async (credential, options) => {
      svc.calls.push(options);
      const entities = [["Bas Verhoeven", 0], ["Verhoeven", 21]].map(([value, start]) => ({
        start, end: start + value.length, text: value, type: "PERSON_NAME", source: "model", entity: 1 }));
      return { statusCode: 200, headers: {}, body: { job_id: "job-1", status: "succeeded", redacted_text: options.body.text,
        entities, unlocated: [], people: [{ entity: 1, name: "Bas Verhoeven" }] } };
    },
  };
  const c = context([{}], { operation: "redact", text, mode: "cloud", countries: "NL", replacement: "token", options: {} }, { svc });
  const [[red]] = await run(c);
  const [person] = red.json.people;
  assert.deepEqual([person.entity, person.name], [1, "Bas Verhoeven"]);
  assert.ok(red.json.tokens[`${person.token}a`] === "Bas Verhoeven" && red.json.tokens[`${person.token}b`] === "Verhoeven");
  const reply = `${red.json.redacted} Groeten aan ${person.token}b.`;
  const restoreWith = (tokens) => run(context([{}], { operation: "restore", text: reply, tokens, options: {} }));
  const [[whole]] = await restoreWith(red.json);
  assert.equal(whole.json.restored, `${text} Groeten aan Bas Verhoeven.`);
  const [[asJson]] = await restoreWith(JSON.stringify(red.json));
  assert.equal(asJson.json.restored, whole.json.restored);
  const [[mapping]] = await restoreWith(red.json.tokens);
  assert.equal(mapping.json.restored, `${text} Groeten aan Verhoeven.`);
});
