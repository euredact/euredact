/**
 * Reversible tokenization: redact({ tokenize: true }) and restore().
 *
 * Mirrors the Python suite (tests/test_tokenize.py) so the two engines cannot
 * drift silently. Run with `npm run test:tokenize`.
 *
 * The use case is a prompt that goes to an LLM and comes back rewritten. The
 * tokens must survive that round trip verbatim, and restore() must put back
 * exactly what was taken out — so most tests assert on the round trip rather
 * than on the tokens themselves, which are random by design.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  EuRedact, TOKEN_ALPHABET, TokenMapper, applyReplacements, formLetter, keyedFormTag, keyedTokenSuffix, restore, tokenKeyBytes,
} from "../sdk.js";
import { toResult } from "../cloud/client.js";
import { CloudError } from "../cloud/errors.js";
import { configure, reset } from "../cloud/config.js";
import { resultChars } from "../cache.js";
import { DetectionSource, EntityType, type Detection, type RedactResult } from "../types.js";

const TOKEN = new RegExp(`^[A-Z][A-Z0-9_]*_[${TOKEN_ALPHABET}]{4}$`);
const PROMPT = "Write an email to Joren (joren.janssens@euredact.be) about the invoice.";

let passed = 0;
const failures: string[] = [];

function test(name: string, fn: () => void): void {
  try {
    fn();
    passed++;
  } catch (e) {
    failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  }
}

const asyncTests: Array<[string, () => Promise<void>]> = [];
function testAsync(name: string, fn: () => Promise<void>): void {
  asyncTests.push([name, fn]);
}

function det(start: number, end: number, text: string, entityType: EntityType | string = EntityType.OTHER): Detection {
  return { entityType, start, end, text, source: DetectionSource.CLOUD, country: null, confidence: "high" };
}

// ── Tokens ─────────────────────────────────────────────────────────────────

test("the alphabet keeps its documented contract", () => {
  // rules-engine#55: documented as vowel-free while A, E, U and Y were in it.
  for (const ch of "AEIOUY01") assert.ok(!TOKEN_ALPHABET.includes(ch), `alphabet contains ${ch}`);
  assert.equal(new Set(TOKEN_ALPHABET).size, TOKEN_ALPHABET.length);
});

test("the prompt use case round-trips", () => {
  const r = new EuRedact().redact(PROMPT, { countries: ["BE"], tokenize: true });
  assert.ok(!r.redactedText.includes("joren.janssens@euredact.be"));
  assert.ok(Object.keys(r.tokens).length > 0);
  for (const [token, value] of Object.entries(r.tokens)) {
    assert.match(token, TOKEN);
    assert.ok(r.redactedText.includes(token));
    assert.ok(PROMPT.includes(value));
  }
  assert.equal(restore(r.redactedText, r.tokens), PROMPT);
});

test("tokens carry the entity type", () => {
  const r = new EuRedact().redact("mail: jan@example.com", { countries: ["NL"], tokenize: true });
  const [token] = Object.keys(r.tokens);
  assert.ok(token.startsWith("EMAIL_"));
  assert.equal(r.tokens[token], "jan@example.com");
});

test("same value, same token within a call", () => {
  const text = "jan@example.com wrote to piet@example.com, cc jan@example.com";
  const r = new EuRedact().redact(text, { countries: ["NL"], tokenize: true });
  assert.equal(Object.keys(r.tokens).length, 2);
  assert.equal(r.detections.length, 3);
  assert.equal(restore(r.redactedText, r.tokens), text);
});

test("a new call gets new tokens", () => {
  const sdk = new EuRedact();
  const a = sdk.redact("mail: jan@example.com", { countries: ["NL"], tokenize: true, cache: false });
  const b = sdk.redact("mail: jan@example.com", { countries: ["NL"], tokenize: true, cache: false });
  assert.notDeepEqual(Object.keys(a.tokens), Object.keys(b.tokens));
});

test("a new call gets new tokens with the default cache", () => {
  // The cache answered the second call with the first one's tokens, linking
  // two prompts, and kept the mapping on the instance (rules-engine#177). The
  // test above passes cache: false and missed it.
  const sdk = new EuRedact();
  const a = sdk.redact("mail: jan@example.com", { countries: ["NL"], tokenize: true });
  const b = sdk.redact("mail: jan@example.com", { countries: ["NL"], tokenize: true });
  assert.notDeepEqual(Object.keys(a.tokens), Object.keys(b.tokens));
  assert.equal((sdk as unknown as { cache: { store: Map<string, unknown> } }).cache.store.size, 0);
  assert.equal(restore(b.redactedText, b.tokens), "mail: jan@example.com");
});

test("tokens are per call, not per instance", () => {
  const sdk = new EuRedact();
  sdk.redact("mail: jan@example.com", { countries: ["NL"], tokenize: true });
  const plain = sdk.redact("mail: jan@example.com", { countries: ["NL"] });
  assert.deepEqual(plain.tokens, {});
  assert.equal(plain.redactedText, "mail: [EMAIL]");
});

test("a custom pattern name is the type prefix", () => {
  const sdk = new EuRedact();
  sdk.addCustomPattern("TICKET", String.raw`\bTCK-\d{5}\b`);
  const r = sdk.redact("see TCK-12345", { tokenize: true });
  const [token] = Object.keys(r.tokens);
  assert.ok(token.startsWith("TICKET_"));
  assert.equal(restore(r.redactedText, r.tokens), "see TCK-12345");
});

test("tokenize and referentialIntegrity are exclusive", () => {
  const sdk = new EuRedact();
  assert.throws(() => sdk.redact("x", { tokenize: true, referentialIntegrity: true }),
                /tokenize and referentialIntegrity/);
});

testAsync("the exclusivity guard runs before the cloud dispatch", async () => {
  await assert.rejects(
    new EuRedact().redactAsync("x", { countries: ["BE"], mode: "cloud", tokenize: true, referentialIntegrity: true }),
    /tokenize and referentialIntegrity/,
  );
});

test("a document that already holds tokens is not collided with", () => {
  const text = "Reply to EMAIL_BCDF and jan@example.com";
  const mapper = new TokenMapper(text, [det(24, 39, "jan@example.com", EntityType.EMAIL)]);
  const seen = new Set<string>();
  for (let i = 0; i < 50; i++) seen.add(mapper.getToken(det(0, 1, "", EntityType.EMAIL), `v${i}`));
  assert.ok(!seen.has("EMAIL_BCDF"));
  assert.equal(seen.size, 50);
});

test("batch carries tokens", () => {
  const texts = ["mail: jan@example.com", "tel +31 6 12345678"];
  const results = new EuRedact().redactBatch(texts, { countries: ["NL"], tokenize: true });
  results.forEach((r, i) => assert.equal(restore(r.redactedText, r.tokens), texts[i]));
});

// ── restore ────────────────────────────────────────────────────────────────

test("an empty mapping is the identity", () =>
  assert.equal(restore("EMAIL_ABCD stays", {}), "EMAIL_ABCD stays"));
test("every occurrence is restored", () =>
  assert.equal(restore("EMAIL_ABCD, again EMAIL_ABCD.", { EMAIL_ABCD: "a@b.c" }), "a@b.c, again a@b.c."));
test("a token glued to other characters is still restored", () =>
  assert.equal(restore("EMAIL_ABCDs inbox", { EMAIL_ABCD: "a@b.c" }), "a@b.cs inbox"));
test("the longest token wins when one prefixes another", () =>
  assert.equal(restore("ID_ABCDEFGH_ABCD and ID_ABCD", { ID_ABCD: "short", ID_ABCDEFGH_ABCD: "long" }),
               "long and short"));
test("dollar patterns in values are literal", () =>
  assert.equal(restore("key SECRET_ABCD", { SECRET_ABCD: "p$&$1$$$'" }), "key p$&$1$$$'"));

// ── Cache ──────────────────────────────────────────────────────────────────

test("a plain hit is not served to a tokenized call", () => {
  const sdk = new EuRedact();
  const text = "mail: jan@example.com";
  assert.equal(sdk.redact(text, { countries: ["NL"] }).redactedText, "mail: [EMAIL]");
  const r = sdk.redact(text, { countries: ["NL"], tokenize: true });
  assert.ok(Object.keys(r.tokens).length > 0 && !r.redactedText.includes("[EMAIL]"));
});

test("tokens count towards the cache budget", () => {
  const base: RedactResult = {
    redactedText: "x", detections: [], source: "rules", degraded: false,
    inferredCountries: [], evidence: [], detectionMode: "declared", tokens: {}, exempted: [],
  };
  const withTokens = { ...base, tokens: { EMAIL_ABCD: "jan@example.com" } };
  assert.equal(resultChars(withTokens) - resultChars(base), "EMAIL_ABCD".length + "jan@example.com".length);
});

// ── applyReplacements: only the cloud path can hand it overlapping spans ────

test("overlapping spans are masked as one region", () => {
  const out = applyReplacements("0123456789", [det(0, 5, "01234"), det(3, 8, "34567")], (_d, s) => `<${s}>`);
  assert.equal(out, "<01234567>89");
});
test("touching spans stay two regions", () =>
  assert.equal(applyReplacements("0123456789", [det(0, 3, "012"), det(3, 6, "345")], (_d, s) => `<${s}>`), "<012><345>6789"));
test("a span inside an earlier one is dropped", () =>
  assert.equal(applyReplacements("0123456789", [det(0, 8, "01234567"), det(3, 5, "34")], () => "#"), "#89"));
test("tokens over overlapping spans still round-trip", () => {
  const text = "0123456789";
  const dets = [det(0, 5, "01234"), det(3, 8, "34567")];
  const mapper = new TokenMapper(text, dets);
  assert.equal(restore(applyReplacements(text, dets, mapper.getToken), mapper.tokens), text);
});

// ── Cloud ──────────────────────────────────────────────────────────────────

const CLOUD_DOC = "Patiënt Bas Verhoeven, mail bas@example.be";
const CLOUD_PAYLOAD = {
  job_id: "job-1",
  status: "succeeded",
  redacted_text: "Patiënt [PERSON_NAME], mail [EMAIL]",
  entities: [
    // Relative to the text the service received, in which the address is
    // already `[EMAIL]`: the rules ran locally (rules-engine#28).
    { start: 8, end: 21, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model", match: "exact_body" },
  ],
  unlocated: [],
};

// ── Keyed tokens: tokenize with tokenKey (rules-engine#210) ──────────────

const KEY = "test-key-0123456789abcdef";
const DOC = "Mail jan@example.be, then jan@example.be again. IBAN NL91 ABNA 0417 1643 00.";
const KEYED = new RegExp(`^[A-Z][A-Z0-9_]*_[${TOKEN_ALPHABET}]{12}$`);
const redactKeyed = (key: string | Uint8Array, sdk = new EuRedact()) =>
  sdk.redact(DOC, { countries: ["NL"], tokenize: true, tokenKey: key });

test("keyed: the derivation is pinned, as in the Python SDK", () => {
  assert.equal(keyedTokenSuffix(new TextEncoder().encode("0123456789abcdef"), "EMAIL", "jan@example.be"), "6QF4K38MBC4S");
});

test("keyed: the same key gives the same tokens in every call", () => {
  const a = redactKeyed(KEY), b = redactKeyed(new TextEncoder().encode(KEY));
  assert.equal(a.redactedText, b.redactedText);
  assert.deepEqual(a.tokens, b.tokens);
  assert.ok(Object.keys(a.tokens).every(t => KEYED.test(t)));
  assert.equal(Object.keys(a.tokens).length, 2);
});

test("keyed: another key gives other tokens", () => {
  const a = Object.keys(redactKeyed(KEY).tokens), b = new Set(Object.keys(redactKeyed(KEY + "!").tokens));
  assert.ok(!a.some(t => b.has(t)));
});

test("keyed: the round trip holds", () => {
  const r = redactKeyed(KEY);
  assert.equal(restore(r.redactedText, r.tokens), DOC);
});

test("keyed: bad keys are refused", () => {
  const sdk = new EuRedact();
  assert.throws(() => sdk.redact(DOC, { countries: ["NL"], tokenize: true, tokenKey: "too-short" }), /16 bytes/);
  assert.throws(() => sdk.redact(DOC, { countries: ["NL"], tokenKey: KEY }), /tokenize/);
  assert.throws(() => sdk.redact(DOC, { countries: ["NL"], tokenize: true, tokenKey: 42 as unknown as string }), TypeError);
});

test("keyed: a collision throws without naming either value", () => {
  const mapper = new TokenMapper("", [], new TextEncoder().encode("0123456789abcdef"));
  // Two values cannot be made to collide through the HMAC, so seed the
  // mapping with a token the second value is known to derive.
  const second = "second@example.be";
  const token = `EMAIL_${keyedTokenSuffix(new TextEncoder().encode("0123456789abcdef"), "EMAIL", second)}`;
  (mapper.tokens as Record<string, string>)[token] = "first@example.be";
  assert.throws(() => mapper.getToken(det(0, 1, "a", EntityType.EMAIL), second), (e: Error) => !e.message.includes("example.be"));
});

test("keyed: without a key tokens stay random", () => {
  const sdk = new EuRedact();
  const a = sdk.redact(DOC, { countries: ["NL"], tokenize: true }), b = sdk.redact(DOC, { countries: ["NL"], tokenize: true });
  assert.ok(Object.keys(a.tokens).every(t => TOKEN.test(t)));
  assert.notDeepEqual(Object.keys(a.tokens), Object.keys(b.tokens));
});

/** Run `fn` with the cloud tier answering every request with `payload`. */
async function withCloud(payload: unknown, fn: () => Promise<void>): Promise<void> {
  const realFetch = globalThis.fetch;
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  globalThis.fetch = async () =>
    new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } });
  try {
    await fn();
  } finally {
    globalThis.fetch = realFetch;
    reset();
  }
}

testAsync("keyed: cloud mode applies the key", () =>
  withCloud(CLOUD_PAYLOAD, async () => {
    const opts = { countries: ["BE"], mode: "cloud" as const, tokenize: true, tokenKey: KEY };
    const a = await new EuRedact().redactAsync(CLOUD_DOC, opts), b = await new EuRedact().redactAsync(CLOUD_DOC, opts);
    assert.equal(a.redactedText, b.redactedText);
    assert.equal(Object.keys(a.tokens).length, 2);
    assert.equal(restore(a.redactedText, a.tokens), CLOUD_DOC);
  }));

testAsync("without tokenize the labels are bracketed", () =>
  withCloud(CLOUD_PAYLOAD, async () => {
    const r = await new EuRedact().redactAsync(CLOUD_DOC, { countries: ["BE"], mode: "cloud" });
    assert.equal(r.redactedText, CLOUD_PAYLOAD.redacted_text);
    assert.deepEqual(r.tokens, {});
  }));

testAsync("tokenize rebuilds from the service spans", () =>
  withCloud(CLOUD_PAYLOAD, async () => {
    const r = await new EuRedact().redactAsync(CLOUD_DOC, { countries: ["BE"], mode: "cloud", tokenize: true });
    assert.equal(r.source, "cloud");
    assert.ok(!r.redactedText.includes("Bas Verhoeven"));
    assert.ok(!r.redactedText.includes("bas@example.be"));
    assert.equal(Object.keys(r.tokens).length, 2);
    assert.equal(restore(r.redactedText, r.tokens), CLOUD_DOC);
  }));

testAsync("overlapping service spans are fully masked", () =>
  withCloud({ ...CLOUD_PAYLOAD, entities: [
    { start: 8, end: 21, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model" },
    { start: 12, end: 27, text: "Verhoeven, mail", type: "OTHER", source: "model" },
  ] }, async () => {
    const r = await new EuRedact().redactAsync(CLOUD_DOC, { countries: ["BE"], mode: "cloud", tokenize: true });
    assert.ok(!r.redactedText.includes("Verhoeven"));
    assert.ok(!r.redactedText.includes("mail"));
    assert.equal(restore(r.redactedText, r.tokens), CLOUD_DOC);
  }));

testAsync("spans that do not match the document throw", () =>
  withCloud({ ...CLOUD_PAYLOAD, entities: [
    { start: 0, end: 7, text: "Someone", type: "PERSON_NAME", source: "model" },
  ] }, async () => {
    await assert.rejects(
      new EuRedact().redactAsync(CLOUD_DOC, { countries: ["BE"], mode: "cloud", tokenize: true }),
      (e: unknown) => e instanceof CloudError && /span offsets/.test(e.message),
    );
  }));

// ── One person, one id (rules-engine#233) ──────────────────────────────────

const PEOPLE = "Jānis Bērziņš rakstīja. Jāņa māte zvanīja Annai Ozolai. Jānis Bērziņš atbildēja.";
const PERSON_IDS: Record<string, unknown> = { "Jānis Bērziņš": 1, "Jāņa": 1, "Annai Ozolai": 2 };

function people(entityOf: (value: string) => unknown = (v) => PERSON_IDS[v]): Detection[] {
  const spans: Array<Record<string, unknown>> = [];
  for (const value of Object.keys(PERSON_IDS)) {
    for (let at = PEOPLE.indexOf(value); at >= 0; at = PEOPLE.indexOf(value, at + 1)) {
      spans.push({ start: at, end: at + value.length, text: value, type: "PERSON_NAME", source: "model", entity: entityOf(value) });
    }
  }
  return toResult({ entities: spans } as never, PEOPLE).detections;
}

test("person: a person's forms share an id with a letter each", () => {
  const dets = people();
  const mapper = new TokenMapper(PEOPLE, dets);
  const out = applyReplacements(PEOPLE, dets, mapper.getToken);
  const tokens = out.match(/PERSON_NAME_[A-Z0-9]{4}[a-z]+/g) ?? [];
  assert.equal(tokens.length, 4);
  const [jb, jana, anna, jb2] = tokens;
  assert.equal(jb, jb2);
  assert.equal(jb.slice(0, -1), jana.slice(0, -1));
  assert.equal(jb.at(-1), "a");
  assert.equal(jana.at(-1), "b");
  assert.notEqual(anna.slice(0, -1), jb.slice(0, -1));
  assert.equal(restore(out, mapper.tokens), PEOPLE);
});
test("person: a reply that drops the letter still restores", () => {
  const dets = people();
  const mapper = new TokenMapper(PEOPLE, dets);
  const out = applyReplacements(PEOPLE, dets, mapper.getToken);
  const person = out.match(/PERSON_NAME_[A-Z0-9]{4}/)![0];
  assert.equal(restore(`Write to ${person} today.`, mapper.tokens), "Write to Jānis Bērziņš today.");
});
test("person: without entity ids every value gets its own token", () => {
  const dets = people(() => undefined);
  assert.ok(dets.every((d) => d.entity === undefined));
  const out = applyReplacements(PEOPLE, dets, new TokenMapper(PEOPLE, dets).getToken);
  assert.equal(new Set(out.match(/PERSON_NAME_[A-Z0-9]{4}(?![a-z])/g)).size, 3);
});
function keyedCall(text: string, forms: string[]): [string, Record<string, string>] {
  const spans: Array<Record<string, unknown>> = [];
  for (const value of forms) {
    for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
      spans.push({ start: at, end: at + value.length, text: value, type: "PERSON_NAME", source: "model", entity: 1 });
    }
  }
  const dets = toResult({ entities: spans } as never, text).detections;
  const mapper = new TokenMapper(text, dets, tokenKeyBytes(KEY));
  return [applyReplacements(text, dets, mapper.getToken), mapper.tokens];
}
test("person: keyed forms keep their token across calls", () => {
  // The same person in two calls whose second forms differ: no token may stand
  // for two forms, so the two mappings merge into one.
  const [aText, a] = keyedCall("Jānis Bērziņš rakstīja. Jāņa māte zvanīja.", ["Jānis Bērziņš", "Jāņa"]);
  const [bText, b] = keyedCall("Jānis Bērziņš atbildēja. Bērziņa kungs piekrita.", ["Jānis Bērziņš", "Bērziņa kungs"]);
  for (const t of Object.keys(a)) if (t in b) assert.equal(a[t], b[t]);
  assert.equal(aText.split(" ")[0], bText.split(" ")[0]);
  assert.equal(restore(`${aText} ${bText}`, { ...a, ...b }),
    "Jānis Bērziņš rakstīja. Jāņa māte zvanīja. Jānis Bērziņš atbildēja. Bērziņa kungs piekrita.");
});
test("person: a keyed form tag is five lower-case letters", () => {
  const key = tokenKeyBytes(KEY);
  const tag = keyedFormTag(key, "PERSON_NAME", "Jāņa");
  assert.match(tag, /^[a-z]{5}$/);
  assert.equal(tag, keyedFormTag(key, "PERSON_NAME", "Jāņa"));
  assert.notEqual(tag, keyedFormTag(tokenKeyBytes(KEY + "!"), "PERSON_NAME", "Jāņa"));
});
test("person: groupNames off gives every value its own token", () => {
  const dets = people();
  const out = applyReplacements(PEOPLE, dets, new TokenMapper(PEOPLE, dets, null, false).getToken);
  const tokens = out.match(/PERSON_NAME_[A-Z0-9]{4}(?![a-z])/g) ?? [];
  assert.equal(tokens.length, 4);
  assert.equal(new Set(tokens).size, 3);
});
test("person: groupNames needs tokenize", () => {
  assert.throws(() => new EuRedact().redact(PEOPLE, { countries: ["LV"], groupNames: false }), /groupNames applies to tokenize/);
  new EuRedact().redact(PEOPLE, { countries: ["LV"], tokenize: true, groupNames: false });
});
test("person: an entity that is not a whole number is ignored", () => {
  for (const bad of [true, "1", 1.5, null]) assert.ok(people(() => bad).every((d) => d.entity === undefined));
});
test("person: form letters run a to z, then aa", () =>
  assert.deepEqual([0, 1, 25, 26, 27, 701, 702].map(formLetter), ["a", "b", "z", "aa", "ab", "zz", "aaa"]));
test("person: restore reads the longest form first", () =>
  assert.equal(restore("PERSON_NAME_K7Q2ab and PERSON_NAME_K7Q2a",
    { PERSON_NAME_K7Q2: "Jan", PERSON_NAME_K7Q2a: "Jan", PERSON_NAME_K7Q2ab: "Jana" }), "Jana and Jan"));

// ── One name per person in changed sentences (rules-engine#248) ────────────

interface RestoreCase { id: string; redacted: string; tokens: Record<string, string>;
  people: Array<{ entity: number; name: string; token?: string }>; text: string; expect: string; as?: string }
const RESTORE_CASES: RestoreCase[] = JSON.parse(
  readFileSync(new URL("../../../conformance/restore_people.json", import.meta.url), "utf8"),
).cases;
for (const c of RESTORE_CASES) {
  test(`both SDKs restore alike: ${c.id}`, () => {
    const result = { redactedText: c.redacted, tokens: c.tokens, people: c.people };
    assert.equal(restore(c.text, c.as === "tokens" ? result.tokens : result), c.expect);
  });
}

function peoplePayload(named: unknown) {
  const entities = [];
  for (const [value, entity] of [["Jānis Bērziņš", 1], ["Jāņa", 1], ["Annai Ozolai", 2]] as const) {
    for (let at = PEOPLE.indexOf(value); at >= 0; at = PEOPLE.indexOf(value, at + 1)) {
      const cp = [...PEOPLE.slice(0, at)].length;
      entities.push({ start: cp, end: cp + [...value].length, text: value, type: "PERSON_NAME", source: "model", entity });
    }
  }
  return { job_id: "job-1", status: "succeeded", redacted_text: PEOPLE, entities, unlocated: [],
    ...(named === undefined ? {} : { people: named }) };
}
const NAMED = [{ entity: 1, name: "Jānis Bērziņš" }, { entity: 2, name: "Anna Ozola" }];
const LV = { countries: ["LV"], mode: "cloud" as const };

testAsync("people: a tokenized cloud result names its people by token", () =>
  withCloud(peoplePayload(NAMED), async () => {
    const r = await new EuRedact().redactAsync(PEOPLE, { ...LV, tokenize: true });
    assert.deepEqual(r.people!.map(p => [p.entity, p.name]), [[1, "Jānis Bērziņš"], [2, "Anna Ozola"]]);
    for (const p of r.people!) assert.ok(p.token! in r.tokens && `${p.token}a` in r.tokens);
    assert.equal(restore(r.redactedText, r), PEOPLE);
    const reply = `Paldies, ${r.people![0].token}b un ${r.people![1].token}a.`;
    assert.equal(restore(reply, r), "Paldies, Jānis Bērziņš un Anna Ozola.");
    assert.equal(restore(reply, r.tokens), "Paldies, Jāņa un Annai Ozolai.");
  }));

testAsync("people: without people from the service the fullest form is used", () =>
  withCloud(peoplePayload(undefined), async () => {
    const r = await new EuRedact().redactAsync(PEOPLE, { ...LV, tokenize: true });
    assert.deepEqual(r.people, []);
    const jb = r.redactedText.match(/PERSON_NAME_[A-Z0-9]{4}/)![0];
    assert.equal(restore(`Paldies, ${jb}b.`, r), "Paldies, Jānis Bērziņš.");
  }));

for (const o of [{ tokenize: false }, { tokenize: true, groupNames: false }]) {
  testAsync(`people: come with the person tokens only: ${JSON.stringify(o)}`, () =>
    withCloud(peoplePayload(NAMED), async () => {
      const r = await new EuRedact().redactAsync(PEOPLE, { ...LV, ...o });
      assert.equal(r.people, undefined);
    }));
}

test("people: an entry that cannot be read is left out", () =>
  assert.deepEqual(toResult({ entities: [], people: [
    { entity: "1", name: "A" }, { entity: 2, name: " " }, "Jan", { entity: true, name: "B" },
    { entity: 3, name: "Ok Name" }] } as never, "").people, [{ entity: 3, name: "Ok Name" }]));

(async () => {
  for (const [name, fn] of asyncTests) {
    try {
      await fn();
      passed++;
    } catch (e) {
      failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
    }
  }
  console.log(`\n${passed} passed, ${failures.length} failed`);
  if (failures.length > 0) {
    console.log("\nFAILURES:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
})();
