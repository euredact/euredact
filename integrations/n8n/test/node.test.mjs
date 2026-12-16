// The built node (dist/), run the way n8n runs it: an execute() context with
// input items, parameters, a credential and n8n's request helper. The helper
// is a scripted euRedact service, so nothing here touches the network.
// (Its own first-response service predates test/helpers.mjs, and is kept.)

import assert from "node:assert/strict";
import { test } from "node:test";

import { DOC, Euredact, EuredactApi, KEY, pkg } from "./helpers.mjs";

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
    const entities = [];
    for (const [value, type] of [["Bas Verhoeven", "PERSON_NAME"], ["diabetes", "MEDICAL_CONDITION"]]) {
      const at = text.indexOf(value);
      if (at >= 0) entities.push({ start: at, end: at + value.length, text: value, type, source: "model", ...(type === "PERSON_NAME" ? { entity: 1 } : {}) });
    }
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
  const c = context([{ id: 7, body: DOC }], { operation: "redact", text: DOC, mode: "rules", replacement: "label", options: { countries: "NL" } });
  const [[out]] = await run(c);
  assert.equal(out.json.id, 7);
  assert.equal(out.json.redacted, "Bas Verhoeven, IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.deepEqual(out.pairedItem, { item: 0 });
  assert.equal(c.svc.calls.length, 0, "local rules send nothing");
});

test("detect lists the detections as plain JSON", async () => {
  const c = context([{}], { operation: "detect", text: DOC, mode: "rules", options: { countries: "", outputField: "pii" } });
  const [[out]] = await run(c);
  assert.deepEqual(out.json.pii.map((d) => [d.type, d.text]), [["BANK_ACCOUNT", "NL91 ABNA 0417 1643 00"], ["EMAIL", "bas@example.nl"]]);
  assert.ok(out.json.pii.every((d) => typeof d.start === "number" && typeof d.rule === "string"));
});

test("mask and partial write the masking styles", async () => {
  for (const [replacement, want] of [["mask", "IBAN **** **** **** **** **"], ["partial", "IBAN **** **** **** **43 00"]]) {
    const c = context([{}], { operation: "redact", text: "IBAN NL91 ABNA 0417 1643 00", mode: "rules", replacement, options: { countries: "NL" } });
    const [[out]] = await run(c);
    assert.equal(out.json.redacted, want);
  }
});

test("reversible tokens round-trip through Restore", async () => {
  const c = context([{}], { operation: "redact", text: DOC, mode: "rules", replacement: "token", stableTokens: false, options: { countries: "NL" } });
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
  const params = { operation: "redact", text: "mail bas@example.nl", mode: "rules", replacement: "token", stableTokens: true, options: { countries: "NL" } };
  const c = context([{}, {}], params, { credentials: { apiKey: "", baseUrl: "", tokenKey: KEY } });
  const [[a, b]] = await run(c);
  assert.equal(a.json.redacted, b.json.redacted);
  assert.match(a.json.redacted, /^mail EMAIL_[A-Z0-9]{12}$/);
  const none = context([{}], params, { credentials: { apiKey: "", baseUrl: "", tokenKey: "" } });
  await assert.rejects(run(none), /token key/);
});

test("cloud mode sends only the masked text, through the credential, and says who is calling", async () => {
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "nl" } });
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
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", replacement: "token", stableTokens: false, options: { countries: "NL" } });
  const [[red]] = await run(c);
  assert.match(red.json.redacted, /^PERSON_NAME_[A-Z0-9]{4}a, IBAN BANK_ACCOUNT_[A-Z0-9]{4}, mail EMAIL_[A-Z0-9]{4}$/);
  const r = context([red.json], { operation: "restore", text: red.json.redacted, tokens: red.json.tokens, options: {} });
  assert.equal((await run(r))[0][0].json.restored, DOC);
});

test("a job that outlives the sync window is polled", async () => {
  const svc = service({ first: { statusCode: 202, headers: { location: "/v1/jobs/job-1" }, body: { job_id: "job-1" } } });
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } }, { svc });
  const [[out]] = await run(c);
  assert.equal(out.json.redacted, "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.deepEqual(svc.calls.map((x) => [x.method, x.url]), [["POST", "https://api.test/v1/redact"], ["GET", "https://api.test/v1/jobs/job-1"]]);
});

test("a rate limit is retried, honouring Retry-After", async () => {
  const svc = service({ first: { statusCode: 429, headers: { "retry-after": "0" }, body: { error: "slow down" } } });
  const c = context([{}], { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } }, { svc });
  const [[out]] = await run(c);
  assert.equal(out.json.redacted, "[PERSON_NAME], IBAN [BANK_ACCOUNT], mail [EMAIL]");
  assert.equal(svc.calls.length, 2);
  assert.equal(svc.calls[0].headers["Idempotency-Key"], svc.calls[1].headers["Idempotency-Key"]);
});

test("an error from the service is a NodeApiError, or the item's error with continue on fail", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } };
  const svc = () => service({ first: { statusCode: 401, headers: {}, body: { error: "invalid API key" } } });
  await assert.rejects(run(context([{}], params, { svc: svc() })), (e) =>
    e.constructor.name === "NodeApiError" && e.message === "The euRedact API key was not accepted"
    && /'API Key' in the euRedact credential/.test(e.description));
  const [[out]] = await run(context([{}], params, { svc: svc(), continueOnFail: true }));
  assert.equal(out.json.error, "The euRedact API key was not accepted");
});

test("every item is processed, in order, and a bad one fails alone with continue on fail", async () => {
  const texts = ["mail a@example.nl", "Bas Verhoeven belt", "mail c@example.nl"];
  const c = context(texts.map((t) => ({ t })), (i) => ({ operation: "redact", text: i === 1 ? 42 : texts[i], mode: "cloud", replacement: "label", options: { countries: "NL" } }), { continueOnFail: true });
  const [out] = await run(c);
  assert.deepEqual(out.map((o) => o.json.redacted ?? o.json.error), ["mail [EMAIL]", "Text must be a string", "mail [EMAIL]"]);
  assert.deepEqual(out.map((o) => o.pairedItem.item), [0, 1, 2]);
});

test("cloud mode refuses a plain-http base URL and a job on another host", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } };
  await assert.rejects(run(context([{}], params, { credentials: { apiKey: "k", baseUrl: "http://gw.example.com", tokenKey: "" } })), /https/);
  const svc = service({ first: { statusCode: 202, headers: { location: "https://elsewhere.example/v1/jobs/1" }, body: {} } });
  await assert.rejects(run(context([{}], params, { svc })), /not on https:\/\/api\.test/);
});

test("an empty Text says so and where to look", async () => {
  // A webhook body without the field the expression reads (rules-engine#295).
  for (const operation of ["redact", "check", "detect"]) {
    const c = context([{ body: {} }], { operation, text: undefined, mode: "rules", replacement: "label", options: {} });
    await assert.rejects(run(c), (e) => e.message === "'Text' is empty" && /\$json\.body\.text/.test(e.description), operation);
  }
});

test("without countries, the node outputs the countries it inferred", async () => {
  // rules-engine#295: from the text's identifiers; with countries given, none.
  const text = "IBAN BE68 5390 0754 7034, rijksregisternummer 85.07.30-033.28";
  for (const operation of ["redact", "check", "detect"]) {
    const [[out]] = await run(context([{}], { operation, text, mode: "rules", replacement: "label", lookFor: "all", options: {} }));
    assert.equal(out.json.inferredCountries[0].country, "BE", operation);
    assert.equal(typeof out.json.inferredCountries[0].score, "number", operation);
    const [[given]] = await run(context([{}], { operation, text, mode: "rules", replacement: "label", lookFor: "all", options: { countries: "BE" } }));
    assert.equal("inferredCountries" in given.json, false, operation);
  }
});

test("in cloud mode with nothing to infer locally, the service's countries are output", async () => {
  // No country is sent, and the service infers one (rules-engine#295).
  const text = "Sofie Janssens woont in Gent.";
  const first = { statusCode: 200, headers: {}, body: { job_id: "job-1", status: "succeeded", redacted_text: text, entities: [], unlocated: [], inferred_countries: [["BE", 0.874]] } };
  const c = context([{}], { operation: "redact", text, mode: "cloud", replacement: "label", options: {} }, { svc: service({ first }) });
  const [[out]] = await run(c);
  assert.equal("country" in c.svc.calls[0].body, false);
  assert.deepEqual(out.json.inferredCountries, [{ country: "BE", score: 0.874 }]);
});

test("cloud mode without a credential says so", async () => {
  const params = { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } };
  await assert.rejects(run(context([{}], params, { credentials: null })), /needs a euRedact credential/);
});

test("restore without a mapping says where to map it from", async () => {
  const c = context([{ output: "Hi PERSON_NAME_K7Q2a" }], { operation: "restore", text: "Hi PERSON_NAME_K7Q2a", tokens: undefined, options: {} });
  await assert.rejects(run(c), (e) => e.message === "'Tokens' is empty" && /\$\('Redact'\)\.item\.json\.tokens/.test(e.description));
});

test("countries come from the list, or an expression, and GB and GR mean UK and EL", async () => {
  const desc = new Euredact().description;
  // An option, not a field: n8n's linter wants fields outside a collection required.
  assert.equal(desc.properties.find((p) => p.name === "countries"), undefined);
  const countries = desc.properties.find((p) => p.name === "options").options.find((o) => o.name === "countries");
  assert.equal(countries.type, "multiOptions");
  assert.equal(countries.options.length, 31);
  assert.ok(countries.options.some((o) => o.name === "Greece (EL)" && o.value === "EL"));
  for (const value of [["UK"], "GB", ["gb"]]) {
    const c = context([{}], { operation: "redact", text: "Ring 020 7946 0958", mode: "cloud", replacement: "label", options: { countries: value } });
    await run(c);
    assert.equal(c.svc.calls[0].body.country, "UK");
  }
});

test("items may differ in mode", async () => {
  const texts = ["mail a@example.nl", "Bas Verhoeven belt"];
  const c = context(texts.map((t) => ({ t })), (i) => ({ operation: "redact", text: texts[i], mode: i === 0 ? "rules" : "cloud", replacement: "label", options: { countries: ["NL"] } }));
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
  const params = { operation: "redact", text: DOC, mode: "cloud", replacement: "label", options: { countries: "NL" } };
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

// ── Check, and what counts (Look For) ─────────────────────────────────────

const runOutputs = (c) => new Euredact().execute.call(c.ctx);

test("check routes items to Found and Not Found, unchanged, with a summary and no values", async () => {
  const texts = ["IBAN NL91 ABNA 0417 1643 00, mail bas@example.nl", "Geen gegevens hier."];
  const c = context(texts.map((t, i) => ({ id: i + 1, t })), (i) => ({ operation: "check", text: texts[i], mode: "rules", lookFor: "all", options: { countries: ["NL"] } }));
  const [found, clean] = await runOutputs(c);
  assert.deepEqual(found.map((o) => o.json.id), [1]);
  assert.deepEqual(clean.map((o) => o.json.id), [2]);
  assert.deepEqual(found[0].json.personalData, { found: true, count: 2, types: ["BANK_ACCOUNT", "EMAIL"] });
  assert.deepEqual(clean[0].json.personalData, { found: false, count: 0, types: [] });
  assert.equal(found[0].json.t, texts[0], "the text is not changed");
  assert.ok(!JSON.stringify(found[0].json.personalData).includes("NL91"), "the summary holds no values");
  assert.deepEqual([found[0].pairedItem, clean[0].pairedItem], [{ item: 0 }, { item: 1 }]);
});

test("check declares two outputs only for the Check operation", () => {
  const outputs = new Euredact().description.outputs;
  assert.equal(typeof outputs, "string");
  assert.match(outputs, /"Found"/);
  assert.match(outputs, /"Not Found"/);
});

test("an item check could not run goes to Found, never to Not Found", async () => {
  const params = { operation: "check", text: DOC, mode: "cloud", lookFor: "all", options: { countries: ["NL"] } };
  const svc = service({ first: { statusCode: 401, headers: {}, body: { error: "invalid API key" } } });
  const [found, clean] = await runOutputs(context([{}], params, { svc, continueOnFail: true }));
  assert.equal(clean.length, 0);
  assert.equal(found[0].json.error, "The euRedact API key was not accepted");
});

test("special categories count only health, biometric and sensitive attributes, in cloud mode", async () => {
  const text = "Bas Verhoeven heeft diabetes, IBAN NL91 ABNA 0417 1643 00.";
  const c = context([{}], { operation: "check", text, mode: "cloud", lookFor: "special", options: { countries: ["NL"] } });
  const [found] = await runOutputs(c);
  assert.deepEqual(found[0].json.personalData, { found: true, count: 1, types: ["MEDICAL_CONDITION"] });
  const d = context([{}], { operation: "detect", text, mode: "cloud", lookFor: "special", options: { countries: ["NL"] } });
  const [[det]] = await runOutputs(d);
  assert.deepEqual(det.json.detections.map((x) => [x.type, x.text]), [["MEDICAL_CONDITION", "diabetes"]]);
  // Nothing special in it: Not Found, though a name and an IBAN are there.
  const e = context([{}], { operation: "check", text: "Bas Verhoeven, IBAN NL91 ABNA 0417 1643 00.", mode: "cloud", lookFor: "special", options: { countries: ["NL"] } });
  const [none, clean] = await runOutputs(e);
  assert.equal(none.length, 0);
  assert.equal(clean.length, 1);
});

test("local rules refuse types only the cloud finds, rather than sending every item to Not Found", async () => {
  const special = context([{}], { operation: "check", text: "x", mode: "rules", lookFor: "special", options: { countries: [] } });
  await assert.rejects(runOutputs(special), (e) => e.message === "Local rules cannot find the selected types" && /Set 'Mode' to 'Cloud'/.test(e.description));
  const names = context([{}], { operation: "check", text: "x", mode: "rules", lookFor: "selected", types: ["PERSON_NAME"], options: { countries: [] } });
  await assert.rejects(runOutputs(names), /Local rules cannot find the selected types/);
  const empty = context([{}], { operation: "check", text: "x", mode: "rules", lookFor: "selected", types: [], options: { countries: [] } });
  await assert.rejects(runOutputs(empty), /'Types' is empty/);
});

test("selected types count only those types", async () => {
  const c = context([{}], { operation: "check", text: "IBAN NL91 ABNA 0417 1643 00, mail bas@example.nl", mode: "rules", lookFor: "selected", types: ["EMAIL"], options: { countries: ["NL"] } });
  const [found] = await runOutputs(c);
  assert.deepEqual(found[0].json.personalData, { found: true, count: 1, types: ["EMAIL"] });
});

// ── Check writes the redacted text from the same request ────────────────────

test("check writes the redacted text on both branches, from one request per item", async () => {
  const texts = ["Bas Verhoeven heeft diabetes, mail bas@example.nl", "Anna belt, mail anna@example.nl"];
  const svc = service();
  const c = context(texts.map((t, i) => ({ id: i + 1 })), (i) => ({ operation: "check", text: texts[i], mode: "cloud", lookFor: "special", replacement: "label", options: { countries: ["NL"] } }), { svc });
  const [found, clean] = await new Euredact().execute.call(c.ctx);
  assert.equal(svc.calls.filter((x) => x.url.endsWith("/v1/redact")).length, 2, "one request per item, not two");
  // Look For decides the branch; the redaction masks every type.
  assert.deepEqual(found.map((o) => o.json.id), [1]);
  assert.equal(found[0].json.redacted, "[PERSON_NAME] heeft [MEDICAL_CONDITION], mail [EMAIL]");
  assert.deepEqual(found[0].json.personalData, { found: true, count: 1, types: ["MEDICAL_CONDITION"] });
  assert.deepEqual(clean.map((o) => o.json.id), [2]);
  assert.equal(clean[0].json.redacted, "Anna belt, mail [EMAIL]");
});

test("check with reversible tokens gives a mapping that Restore uses", async () => {
  const text = "IBAN NL91 ABNA 0417 1643 00, mail bas@example.nl";
  const [found] = await run(context([{}], { operation: "check", text, mode: "rules", lookFor: "all", replacement: "token", options: { countries: ["NL"] } }));
  const item = found[0].json;
  assert.match(item.redacted, /^IBAN BANK_ACCOUNT_[A-Z0-9]{4}, mail EMAIL_[A-Z0-9]{4}$/);
  const [[back]] = await run(context([{}], { operation: "restore", text: item.redacted, tokens: item.tokens, options: {} }));
  assert.equal(back.json.restored, text);
});

test("check takes the masking styles and the mask character", async () => {
  const text = "IBAN NL91 ABNA 0417 1643 00";
  const [found] = await run(context([{}], { operation: "check", text, mode: "rules", lookFor: "all", replacement: "partial", options: { countries: ["NL"], maskChar: "#" } }));
  assert.equal(found[0].json.redacted, "IBAN #### #### #### ##43 00");
});


test("a long document's people go to the grouping with each part's numbers", async () => {
  // Two parts of under 12,000 characters each, the name in both
  // (rules-engine#247): one row per (part, name), with the part's number.
  const filler = "Het dossier werd besproken en de stappen werden vastgelegd. ".repeat(180);
  const text = `Bas Verhoeven belde. ${filler}\n\n${filler}Bas Verhoeven tekende.`;
  const c = context([{}], { operation: "redact", text, mode: "cloud", replacement: "token", options: { countries: "NL" } });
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
  const c = context([{}], { operation: "redact", text, mode: "cloud", replacement: "token", options: { countries: "NL" } }, { svc });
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

test("Check with tokens writes people beside the mapping, as Redact does", async () => {
  // rules-engine#248: Restore takes Check's output too.
  const text = "Bas Verhoeven belde.";
  const svc = {
    calls: [],
    handler: async (credential, options) => {
      svc.calls.push(options);
      return { statusCode: 200, headers: {}, body: { job_id: "job-1", status: "succeeded", redacted_text: options.body.text,
        entities: [{ start: 0, end: 13, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model", entity: 1 }],
        unlocated: [], people: [{ entity: 1, name: "Bas Verhoeven" }] } };
    },
  };
  const c = context([{}], { operation: "check", text, mode: "cloud", lookFor: "all", replacement: "token", options: { countries: ["NL"] } }, { svc });
  const [[found]] = await run(c);
  assert.deepEqual(found.json.people.map((p) => [p.entity, p.name]), [[1, "Bas Verhoeven"]]);
  const [[back]] = await run(context([{}], { operation: "restore", text: `Groeten, ${found.json.people[0].token}.`, tokens: found.json, options: {} }));
  assert.equal(back.json.restored, "Groeten, Bas Verhoeven.");
});

test("cloud mode without a country sends the countries it inferred, flagged as inferred", async () => {
  // rules-engine#281: the masked text leaves the service little to infer from.
  const c = context([{}], { operation: "redact", text: "Bel 06 41 27 33 90 of NL91 ABNA 0417 1643 00.", mode: "cloud", replacement: "label", options: {} });
  await run(c);
  const body = c.svc.calls[0].body;
  assert.equal(body.country, "NL");
  assert.equal(body.countries_inferred, true);
});

test("cloud mode with nothing to infer sends no country and no flag", async () => {
  const c = context([{}], { operation: "redact", text: "Bas Verhoeven belde over de bestelling.", mode: "cloud", replacement: "label", options: {} });
  const [[item]] = await run(c);
  const body = c.svc.calls[0].body;
  assert.ok(!("country" in body) && !("countries" in body) && !("countries_inferred" in body));
  assert.equal(item.json.redacted, "[PERSON_NAME] belde over de bestelling.");
});

test("a gateway that refuses a request without a country says what to do", async () => {
  // Before euredact-inference#470 the gateway answers 422 when no country is sent.
  const svc = service({ first: { statusCode: 422, headers: {}, body: { detail: [
    { type: "value_error", loc: ["body"], msg: "Value error, country or countries is required" }] } } });
  const c = context([{}], { operation: "redact", text: "Bas Verhoeven belde over de bestelling.", mode: "cloud", replacement: "label", options: {} }, { svc, continueOnFail: true });
  const [[item]] = await run(c);
  assert.equal(item.json.error, "The euRedact service needs a country for this text");
});

test("a country the user gives is sent without the inferred flag", async () => {
  const c = context([{}], { operation: "redact", text: "Bel 06 41 27 33 90 of NL91 ABNA 0417 1643 00.", mode: "cloud", replacement: "label", options: { countries: ["BE"] } });
  await run(c);
  assert.equal(c.svc.calls[0].body.country, "BE");
  assert.ok(!("countries_inferred" in c.svc.calls[0].body));
});

test("cloud mode takes several countries: masked locally for all, and all sent", async () => {
  // A document that spans two jurisdictions (rules-engine#209).
  const text = "Werkgever NL, werknemer BE: rijksregisternummer 85.07.30-033.28, BSN 111222333.";
  const c = context([{}], { operation: "redact", text, mode: "cloud", replacement: "label", options: { countries: ["NL", "BE"] } });
  await run(c);
  const [sent] = c.svc.calls.filter((call) => call.url.endsWith("/v1/redact")).map((call) => call.body);
  assert.deepEqual([sent.country, sent.countries], ["NL", ["NL", "BE"]]);
  assert.ok(!sent.text.includes("85.07.30-033.28") && !sent.text.includes("111222333"));
});
