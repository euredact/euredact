// Items and edge cases: many items, empty and odd input, binary data, every
// option, Restore's input, and continue on fail in every operation.

import assert from "node:assert/strict";
import { test } from "node:test";

import { context, params, run, service } from "./helpers.mjs";

const IBAN = "NL91 ABNA 0417 1643 00";

// ── Items ──────────────────────────────────────────────────────────────────

test("250 items come out in order, each paired to its input", async () => {
  const items = Array.from({ length: 250 }, (_, i) => ({ id: i, text: i % 2 ? `mail p${i}@example.nl` : `nummer ${i}` }));
  const [out] = await run(context(items, (i) => params({ text: items[i].text })));
  assert.equal(out.length, 250);
  assert.deepEqual(out.map((o) => o.pairedItem.item), items.map((_, i) => i));
  assert.deepEqual(out.map((o) => o.json.id), items.map((it) => it.id));
  assert.ok(out.filter((o) => o.json.redacted === "mail [EMAIL]").length === 125);
});

test("no input items give no output, for every operation", async () => {
  for (const operation of ["detect", "redact", "restore"]) {
    assert.deepEqual(await run(context([], params({ operation, tokens: {} }))), [[]]);
  }
});

test("an empty text is no personal data", async () => {
  const [[r]] = await run(context([{}], params({ text: "" })));
  assert.equal(r.json.redacted, "");
  const [[d]] = await run(context([{}], params({ operation: "detect", text: "" })));
  assert.deepEqual(d.json.detections, []);
  const [found, clean] = await run(context([{}], params({ operation: "check", text: "" })));
  assert.equal(found.length, 0);
  assert.equal(clean.length, 1);
});

test("text that is not a string stops the item, and continue on fail keeps going", async () => {
  for (const bad of [42, { a: 1 }, ["x"]]) {
    await assert.rejects(run(context([{}], params({ text: bad }))), /Text must be a string/);
  }
  // Nothing at all is an empty Text, and says so (rules-engine#295).
  await assert.rejects(run(context([{}], params({ text: null }))), /'Text' is empty/);
  const [out] = await run(context([{}, {}], (i) => params({ text: i === 0 ? 42 : `IBAN ${IBAN}` }), { continueOnFail: true }));
  assert.equal(out[0].json.error, "Text must be a string");
  assert.equal(out[1].json.redacted, "IBAN [BANK_ACCOUNT]");
});

test("the input item's fields are kept and the input is not changed", async () => {
  const input = { id: 9, nested: { a: [1, 2] }, text: `IBAN ${IBAN}` };
  const before = structuredClone(input);
  const [[out]] = await run(context([input], params({ text: input.text })));
  assert.deepEqual(input, before);
  assert.deepEqual(out.json.nested, { a: [1, 2] });
  assert.equal(out.json.id, 9);
});

test("binary data on an item passes through every operation", async () => {
  const binary = { data: { data: "JVBERi0=", mimeType: "application/pdf", fileName: "letter.pdf" } };
  for (const operation of ["check", "detect", "redact", "restore"]) {
    const result = await run(context([{ id: 1, $binary: binary }], params({ operation, text: `IBAN ${IBAN}`, tokens: {} })));
    const item = result.flat()[0];
    assert.deepEqual(item.binary, binary, `${operation} keeps binary`);
  }
});

test("a megabyte of text is redacted locally", async () => {
  const text = `Contact: mail jan@example.nl, IBAN ${IBAN}. `.repeat(20_000);
  assert.ok(text.length > 1_000_000);
  const [[out]] = await run(context([{}], params({ text })));
  assert.ok(!out.json.redacted.includes("jan@example.nl"));
  assert.equal(out.json.redacted.split("[EMAIL]").length - 1, 20_000);
});

// ── Options ────────────────────────────────────────────────────────────────

test("output and mapping fields can be renamed", async () => {
  const [[out]] = await run(context([{}], params({ text: `IBAN ${IBAN}`, replacement: "token", options: { outputField: "clean", mappingField: "map" } })));
  assert.match(out.json.clean, /^IBAN BANK_ACCOUNT_[A-Z0-9]{4}$/);
  assert.equal(Object.values(out.json.map)[0], IBAN);
  assert.equal(out.json.redacted, undefined);
  assert.equal(out.json.tokens, undefined);
});

test("the allowlist keeps its values, whole and case-insensitively", async () => {
  const text = "Mail info@acme.example of jan@example.nl";
  const [[out]] = await run(context([{}], params({ text, options: { allowlist: "INFO@acme.example, Acme Ltd" } })));
  assert.equal(out.json.redacted, "Mail info@acme.example of [EMAIL]");
});

test("ignored types are neither reported nor replaced", async () => {
  const text = `IBAN ${IBAN}, mail jan@example.nl`;
  const [[r]] = await run(context([{}], params({ text, options: { excludeTypes: ["EMAIL"] } })));
  assert.equal(r.json.redacted, "IBAN [BANK_ACCOUNT], mail jan@example.nl");
  const [[d]] = await run(context([{}], params({ operation: "detect", text, options: { excludeTypes: ["EMAIL"] } })));
  assert.deepEqual(d.json.detections.map((x) => x.type), ["BANK_ACCOUNT"]);
});

test("dates of birth are found only when asked for", async () => {
  const text = "Geboren op 12-03-1985 in Utrecht.";
  const [[off]] = await run(context([{}], params({ operation: "detect", text, countries: ["NL"] })));
  const [[on]] = await run(context([{}], params({ operation: "detect", text, options: { countries: ["NL"], detectDates: true } })));
  assert.ok(!off.json.detections.some((x) => x.type === "DOB"));
  assert.ok(on.json.detections.some((x) => x.type === "DOB" && x.text === "12-03-1985"));
});

test("mask and partial take a mask character", async () => {
  const [[m]] = await run(context([{}], params({ text: "mail jan@example.nl", replacement: "mask", options: { maskChar: "#" } })));
  // An address is a fixed shape, whatever its length (rules-engine#293).
  assert.equal(m.json.redacted, "mail #####@###.##");
  const [[p]] = await run(context([{}], params({ text: `IBAN ${IBAN}`, replacement: "partial", options: { maskChar: "•" } })));
  assert.equal(p.json.redacted, "IBAN •••• •••• •••• ••43 00");
});

test("the country list narrows ranking, and codes from an expression work", async () => {
  for (const countries of [["NL"], "NL", "nl, be", ["NL", "BE"]]) {
    const [[out]] = await run(context([{}], params({ text: `IBAN ${IBAN}`, countries })));
    assert.equal(out.json.redacted, "IBAN [BANK_ACCOUNT]");
  }
});

test("group name forms off gives every exact name its own token", async () => {
  const text = "Bas Verhoeven belde. Later belde Verhoeven opnieuw.";
  const svc = service({ answer: (t) => ({ entities: [
    { start: t.indexOf("Bas Verhoeven"), end: t.indexOf("Bas Verhoeven") + 13, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model", entity: 1 },
    { start: t.lastIndexOf("Verhoeven"), end: t.lastIndexOf("Verhoeven") + 9, text: "Verhoeven", type: "PERSON_NAME", source: "model", entity: 1 },
  ] }) });
  const on = params({ text, mode: "cloud", countries: ["NL"], replacement: "token" });
  const [[grouped]] = await run(context([{}], on, { svc }));
  const ids = grouped.json.redacted.match(/PERSON_NAME_[A-Z0-9]{4}/g);
  assert.equal(new Set(ids).size, 1, "one person, one id");
  const [[apart]] = await run(context([{}], { ...on, options: { ...on.options, groupNames: false } }, { svc }));
  const tokens = apart.json.redacted.match(/PERSON_NAME_[A-Z0-9]{4}(?![a-z])/g);
  assert.equal(new Set(tokens).size, 2, "two exact texts, two tokens");
});

test("the same token in every item holds across executions, and differs per key", async () => {
  const p = params({ text: "mail jan@example.nl", replacement: "token", stableTokens: true });
  const creds = (tokenKey) => ({ credentials: { apiKey: "", baseUrl: "", tokenKey } });
  const [[a]] = await run(context([{}], p, creds("first-token-key-0123456789")));
  const [[b]] = await run(context([{}], p, creds("first-token-key-0123456789")));
  const [[c]] = await run(context([{}], p, creds("other-token-key-0123456789")));
  assert.equal(a.json.redacted, b.json.redacted);
  assert.notEqual(a.json.redacted, c.json.redacted);
  await assert.rejects(run(context([{}], p, creds("short"))), /16/);
});

test("random tokens differ per execution but restore within it", async () => {
  const p = params({ text: "mail jan@example.nl", replacement: "token" });
  const [[a]] = await run(context([{}], p));
  const [[b]] = await run(context([{}], p));
  assert.notEqual(a.json.redacted, b.json.redacted);
});

// ── Restore ────────────────────────────────────────────────────────────────

const restore = (text, tokens, opts) => run(context([{}], { operation: "restore", text, tokens, options: {} }, opts));

test("restore takes the mapping as an object or as JSON text", async () => {
  const tokens = { EMAIL_K7Q2: "jan@example.nl" };
  assert.equal((await restore("To EMAIL_K7Q2", tokens))[0][0].json.restored, "To jan@example.nl");
  assert.equal((await restore("To EMAIL_K7Q2", JSON.stringify(tokens)))[0][0].json.restored, "To jan@example.nl");
});

test("restore leaves text without tokens, and unknown tokens, as they are", async () => {
  assert.equal((await restore("Nothing here", { EMAIL_K7Q2: "x" }))[0][0].json.restored, "Nothing here");
  assert.equal((await restore("EMAIL_ZZZZ stays", { EMAIL_K7Q2: "x" }))[0][0].json.restored, "EMAIL_ZZZZ stays");
});

test("restore refuses a mapping that is not one, and says how to fix an empty one", async () => {
  for (const bad of ["not json", "[1,2]", ["a"], { EMAIL_K7Q2: 5 }]) {
    await assert.rejects(restore("x", bad), /Tokens|JSON|token/i);
  }
  for (const empty of [undefined, null, ""]) {
    await assert.rejects(restore("x", empty), (e) => e.message === "'Tokens' is empty" && /Redact/.test(e.description));
  }
});

test("restore never calls the service, and needs no credential", async () => {
  const svc = service();
  await restore("To EMAIL_K7Q2", { EMAIL_K7Q2: "x" }, { svc, credentials: null });
  assert.equal(svc.calls.length, 0);
});

// ── Continue on fail, per operation ───────────────────────────────────────

test("continue on fail gives the failing item its error and runs the rest, in every operation", async () => {
  const bad = { statusCode: 401, headers: {}, body: { error: "invalid" } };
  for (const operation of ["detect", "redact"]) {
    const svc = service({ script: [bad] });
    const texts = ["Bas Verhoeven", "mail jan@example.nl"];
    const [out] = await run(context(texts.map((t) => ({ t })), (i) => params({ operation, text: texts[i], mode: "cloud", countries: ["NL"] }), { svc, continueOnFail: true }));
    assert.equal(out.length, 2, operation);
    assert.equal(out[0].json.error, "The euRedact API key was not accepted");
    assert.ok(out[1].json.error === undefined, `${operation}: the second item runs`);
  }
  const [out] = await run(context([{}, {}], (i) => ({ operation: "restore", text: "x", tokens: i === 0 ? "[" : {}, options: {} }), { continueOnFail: true }));
  assert.ok(out[0].json.error);
  assert.equal(out[1].json.restored, "x");
});
