/**
 * Cloud mode for documents over the input cap (rules-engine#183). Mirrors
 * tests/test_cloud_chunking.py: through the real client and a scripted service
 * that refuses anything over its cap with 413, finds the names it is told to
 * in whatever text it receives, and reports usage. The cut positions are
 * shared with the Python SDK in conformance/cloud_chunking.json.
 * Run with `npm run test:cloud-chunking`.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { EuRedact, restore } from "../sdk.js";
import { EntityType } from "../types.js";
import { configure, reset } from "../cloud/config.js";
import { CloudError, TooLargeError } from "../cloud/errors.js";
import { plan } from "../cloud/chunking.js";
import type { ChunkInfo, RedactOptions } from "../index.js";

const IBAN = "NL91 ABNA 0417 1643 00";
const NAME = "Anneke Verbruggen";

/** A long Dutch letter: a name and an IBAN in every fourth paragraph. */
function documentText(paragraphs = 60): string {
  const out: string[] = [];
  for (let i = 0; i < paragraphs; i++) {
    let body = ("De patiënt kwam op controle en vertelde over de klachten van "
      + "de afgelopen weken. Er werd een vervolgafspraak gemaakt. ").repeat(4);
    if (i % 4 === 0) body += `Contact: ${NAME}, rekening ${IBAN}. `;
    out.push(`Paragraaf ${i}. ${body}`);
  }
  return out.join("\n\n");
}

class Service {
  sent: string[] = [];
  keys: string[] = [];
  /** Bodies and headers of POST /v1/people/group (rules-engine#233). */
  grouped: unknown[] = [];
  groupHeaders: Headers[] = [];
  constructor(readonly opts: {
    cap?: number; failOn?: number; findOnlyFirst?: boolean; find?: string[];
    /** true: each job numbers every person 1. A list: request i's numbers by
     *  name, as the model groups the people of one part (rules-engine#247). */
    entity?: boolean | Array<Record<string, number>>;
    /** The numbers the grouping answers, by name; a name it does not list is a
     *  person of its own. A gateway before #247 ignores `parts` and `groups`;
     *  with `rows` it answers by `JSON.stringify([part, name])` as one with
     *  #247 does, and `partsStatus` is its answer to a request with parts. */
    people?: Record<string, number>; rows?: Record<string, number>;
    groupStatus?: number; partsStatus?: number; groupUnreachable?: boolean;
    /** The service's names (rules-engine#248): request i's people by number,
     *  and the grouping's people of the whole document. */
    named?: Array<Record<number, string>>; groupNamed?: Array<{ entity: number; name: string }>;
  } = {}) {}
  get cap(): number { return this.opts.cap ?? 13_000; }

  handle(text: string, key: string): Response {
    this.sent.push(text);
    this.keys.push(key);
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    if (text.length > this.cap) return json(413, { error: "input too large" });
    if (this.opts.failOn === this.sent.length) return json(400, { error: "bad request" });
    const entities = [];
    const find = this.opts.find ?? [NAME];
    const numbers: Record<string, number> = Array.isArray(this.opts.entity) ? this.opts.entity[this.sent.length - 1]
      : this.opts.entity ? Object.fromEntries(find.map(n => [n, 1])) : {};
    if (!(this.opts.findOnlyFirst && this.sent.length > 1)) {
      const taken: Array<[number, number]> = [];
      for (const needle of find) {
        for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
          // A name inside one found already is part of it, as the model
          // answers: "Peeters" in "Jan Peeters" is no span.
          if (taken.some(([s, e]) => s <= at && at < e)) continue;
          taken.push([at, at + needle.length]);
          // The service counts code points, as the real one does.
          const cp = [...text.slice(0, at)].length;
          entities.push({ start: cp, end: cp + [...needle].length, text: needle, type: "PERSON_NAME",
            source: "model", score: 0.97, confidence: "high",
            // Each job numbers its people from 1.
            ...(needle in numbers ? { entity: numbers[needle] } : {}) });
        }
      }
    }
    const tokens = Math.floor(text.length / 4);
    const named = this.opts.named?.[this.sent.length - 1];
    return json(200, {
      ...(named ? { people: Object.entries(named).map(([n, name]) => ({ entity: Number(n), name })) } : {}),
      job_id: `job-${this.sent.length}`, status: "succeeded", redacted_text: text, entities,
      unlocated: [], model_version: "euredact-4b@test",
      usage: { tokens, billing_rate: 1.0, credits: tokens, factors: [] },
    });
  }

  group(body: { names: string[]; parts?: number[] }, headers: Headers): Response {
    this.grouped.push(body);
    this.groupHeaders.push(headers);
    if (this.opts.groupUnreachable) throw new TypeError("fetch failed");
    const json = (status: number, payload: unknown) =>
      new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
    if ((this.opts.groupStatus ?? 200) !== 200) return json(this.opts.groupStatus!, { error: "nope" });
    if (body.parts && (this.opts.partsStatus ?? 200) !== 200) {
      return json(this.opts.partsStatus!, { error: "unexpected fields" });
    }
    const people = this.opts.groupNamed ? { people: this.opts.groupNamed } : {};
    if (body.parts && this.opts.rows) {
      return json(200, { ...people,
        entity: body.names.map((n, i) => this.opts.rows![JSON.stringify([body.parts![i], n])]) });
    }
    const numbers = new Map<string, number>();
    for (const n of body.names) if (!numbers.has(n)) numbers.set(n, this.opts.people?.[n] ?? 100 + numbers.size);
    return json(200, { entity: body.names.map(n => numbers.get(n)) });
  }

  get tokens(): number {
    return this.sent.filter(t => t.length <= this.cap).reduce((a, t) => a + Math.floor(t.length / 4), 0);
  }
}

let service = new Service();

async function withService<T>(fn: () => Promise<T>): Promise<T> {
  const realFetch = globalThis.fetch;
  configure({ apiKey: "erk_test", baseUrl: "https://api.test" });
  globalThis.fetch = async (url: unknown, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    if (String(url).endsWith("/v1/people/group")) return service.group(JSON.parse(String(init?.body)), headers);
    return service.handle(JSON.parse(String(init?.body)).text, headers.get("Idempotency-Key") ?? "");
  };
  try {
    return await fn();
  } finally {
    globalThis.fetch = realFetch;
    reset();
  }
}

const redact = (text: string, options: RedactOptions = {}) =>
  withService(() => new EuRedact().redactAsync(text, { countries: ["NL"], mode: "cloud", ...options }));

let passed = 0;
const failures: string[] = [];

async function check(name: string, fn: () => Promise<void> | void): Promise<void> {
  service = new Service();
  try {
    await fn();
    passed++;
  } catch (e) {
    failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  }
}

const names = (r: { detections: Array<{ entityType: string }> }) =>
  r.detections.filter(d => d.entityType === "PERSON_NAME");
const count = (text: string, needle: string) => text.split(needle).length - 1;

interface Case { id: string; text: string; protected: Array<[number, number]>; max_chars: number; overlap: number;
  expect: Array<[number, number]> }
const CASES: Case[] = JSON.parse(
  readFileSync(new URL("../../../conformance/cloud_chunking.json", import.meta.url), "utf8"),
).cases;

(async () => {
  await check("a long document is split, sent and merged into one result", async () => {
    const text = documentText();
    assert.ok(text.length > 20_000);
    const r = await redact(text);
    assert.ok(service.sent.length > 1);
    for (const d of r.detections) assert.equal(text.slice(d.start, d.end), d.text);
    assert.equal(names(r).length, count(text, NAME));
    assert.ok(!r.redactedText.includes(NAME) && !r.redactedText.includes(IBAN));
    const spans = r.detections.map(d => `${d.start}|${d.end}|${d.entityType}`);
    assert.equal(new Set(spans).size, spans.length);
    const chunks = r.cloud!.chunks!;
    assert.equal(chunks.length, service.sent.length);
    assert.equal(chunks[0].start, 0);
    assert.equal(chunks[chunks.length - 1].end, text.length);
    assert.ok(chunks.every(c => c.total === chunks.length && c.jobId));
    assert.equal(r.cloud!.usage!.tokens, service.tokens);
    assert.equal(r.cloud!.usage!.tokens, chunks.reduce((a, c) => a + c.tokens!, 0));
    assert.equal(r.cloud!.jobId, null);
  });

  await check("only masked text is sent and no placeholder is cut", async () => {
    await redact(documentText());
    for (const part of service.sent) {
      assert.ok(!part.includes(IBAN));
      assert.equal(count(part, "["), count(part, "]"));
    }
  });

  await check("a short document is one request under the caller's key", async () => {
    const r = await redact(`Mail ${NAME} over de afspraak.`, { idempotencyKey: "doc-7" });
    assert.deepEqual(service.keys, ["doc-7"]);
    assert.equal(r.cloud!.chunks, undefined);
    assert.equal(r.cloud!.jobId, "job-1");
  });

  await check('chunking: "off" is today\'s behaviour', async () => {
    await assert.rejects(redact(documentText(), { chunking: "off" }), TooLargeError);
    assert.equal(service.sent.length, 1);
  });

  await check("a retried document reuses every part key", async () => {
    const text = documentText();
    await redact(text, { idempotencyKey: "letter-1" });
    const first = [...service.keys];
    service = new Service();
    await redact(text, { idempotencyKey: "letter-1" });
    assert.deepEqual(service.keys, first);
    assert.equal(new Set(first).size, first.length);
    assert.ok(first.every(k => k.startsWith("letter-1:")));
  });

  await check("the part keys match the Python SDK's", async () => {
    // sha256 of the part, as part_key computes it: a document retried from
    // the other SDK bills no part twice.
    const { partKey } = await import("../cloud/chunking.js");
    assert.equal(partKey("k", 2, "abc"), "k:2:ba7816bf8f01cfea");
  });

  await check("a failed part fails the document", async () => {
    service = new Service({ failOn: 2 });
    await assert.rejects(redact(documentText()), (err: unknown) => {
      assert.ok(err instanceof CloudError);
      assert.equal((err as CloudError & { chunksCompleted: number }).chunksCompleted, 1);
      assert.match(err.message, /1 completed and billed/);
      return true;
    });
  });

  await check("a part the service still refuses is halved", async () => {
    service = new Service({ cap: 5_000 });
    const text = documentText();
    const r = await redact(text, { chunking: { maxChars: 8_000 } });
    assert.ok(service.sent.every(t => t.length <= 8_000));
    assert.equal(names(r).length, count(text, NAME));
  });

  await check("maxChunks refuses before anything is sent", async () => {
    await assert.rejects(redact(documentText(), { chunking: { maxChunks: 1 } }), /maxChunks/);
    assert.deepEqual(service.sent, []);
  });

  for (const o of [{}, { tokenize: true, groupNames: false }]) {
    for (const chunking of ["auto", "off"] as const) {
      await check(`no person numbers unless tokens use them (rules-engine#233): ${JSON.stringify(o)} ${chunking}`, async () => {
        service = new Service({ entity: true, cap: chunking === "off" ? 1e9 : 13_000 });
        const r = await redact(documentText(), { chunking, ...o });
        const people = r.detections.filter((d) => d.entityType === EntityType.PERSON_NAME);
        assert.ok(people.length > 0 && people.every((d) => d.entity === undefined));
        assert.deepEqual(service.grouped, []);
        service = new Service();
      });
    }
  }

  await check("a value found in one part is masked in the others", async () => {
    service = new Service({ findOnlyFirst: true });
    const text = documentText();
    const r = await redact(text);
    assert.ok(!r.redactedText.includes(NAME));
    service = new Service({ findOnlyFirst: true });
    const kept = await redact(text, { chunking: { propagate: false } });
    assert.ok(kept.redactedText.includes(NAME));
  });

  await check("parts sent in parallel give the same result", async () => {
    const text = documentText();
    const one = await redact(text);
    service = new Service();
    const many = await redact(text, { chunking: { concurrency: 3 } });
    assert.deepEqual(many.detections.map(d => [d.start, d.end]), one.detections.map(d => [d.start, d.end]));
  });

  await check("a custom splitter and progress", async () => {
    const text = [documentText(10), documentText(10), documentText(10)].join("\f");
    const seen: ChunkInfo[] = [];
    const splitter = (t: string) => [...t].flatMap((c, i) => (c === "\f" ? [i] : []));
    const r = await redact(text, { chunking: { splitter, onChunk: c => seen.push(c) } });
    assert.deepEqual(seen.map(c => c.index), r.cloud!.chunks!.map((_, i) => i));
    assert.ok(seen.every(c => c.total === r.cloud!.chunks!.length));
  });

  await check("the splitter cuts where it says", async () => {
    // Three sections that would go as one request: the splitter makes them three.
    const text = [documentText(2), documentText(2), documentText(2)].join("\f");
    assert.ok(text.length < 12_000);
    const splitter = (t: string) => [...t].flatMap((c, i) => (c === "\f" ? [i] : []));
    const r = await redact(text, { chunking: { splitter, overlapChars: 0 } });
    assert.equal(service.sent.length, 3);
    const [first, ...rest] = text.split("\f");
    assert.deepEqual(r.cloud!.chunks!.map(c => text.slice(c.start, c.end)), [first, ...rest.map(x => "\f" + x)]);
  });

  await check("chunking is cloud-only", () => {
    assert.throws(() => new EuRedact().redact("x", { chunking: "off" }), /cloud/);
  });

  await check("the plan never cuts a placeholder and stays under the limit", () => {
    const text = ("woord ".repeat(30) + "[BANK_ACCOUNT] ").repeat(20);
    const prot: Array<[number, number]> = [];
    for (let at = text.indexOf("[BANK_ACCOUNT]"); at >= 0; at = text.indexOf("[BANK_ACCOUNT]", at + 1)) {
      prot.push([at, at + 14]);
    }
    const parts = plan(text, prot, 200, 20);
    assert.equal(parts[0][0], 0);
    assert.equal(parts[parts.length - 1][1], text.length);
    for (const [start, end] of parts) {
      assert.ok(end - start <= 200);
      assert.ok(!prot.some(([s, e]) => (s < start && start < e) || (s < end && end < e)));
    }
    for (let i = 1; i < parts.length; i++) assert.ok(parts[i][0] < parts[i - 1][1]);
  });

  await check("text outside the BMP is cut and placed by code point", async () => {
    // Every paragraph opens with an emoji: two UTF-16 units, one code point.
    const text = documentText().split("\n\n").map(p => `\u{1F4CB} ${p}`).join("\n\n");
    const r = await redact(text);
    assert.ok(service.sent.length > 1);
    for (const d of r.detections) assert.equal(text.slice(d.start, d.end), d.text);
    assert.equal(names(r).length, count(text, NAME));
    assert.ok(service.sent.every(t => !/[\uD800-\uDBFF]$/.test(t) && !/^[\uDC00-\uDFFF]/.test(t)));
    for (const c of r.cloud!.chunks!) assert.ok(!/[\uDC00-\uDFFF]/.test(text[c.start] ?? ""));
  });

  await check("cloud sources are kept", async () => {
    const r = await redact(documentText());
    assert.deepEqual(new Set(r.detections.map(d => d.source)), new Set(["rules", "cloud"]));
  });

  // ── People over a document sent in parts (rules-engine#233) ──────────────
  const FILLER = "Het dossier werd besproken en de volgende stappen werden vastgelegd in het verslag van de vergadering. ".repeat(6);
  const twoParts = () => `Jan Peeters belde. ${FILLER}Peeters vroeg om een afspraak.\n\n`
    + `Marie Peeters schreef. ${FILLER}Peeters tekende. Jan Peeters keek mee.`;
  const peopleService = (o: ConstructorParameters<typeof Service>[0] = {}) =>
    new Service({ find: ["Marie Peeters", "Jan Peeters", "Peeters"], entity: true, ...o });
  const PEOPLE = { "Jan Peeters": 1, Peeters: 2, "Marie Peeters": 3 };
  const tokenized = (text: string, o: RedactOptions = {}) =>
    redact(text, { tokenize: true, chunking: { maxChars: 1_000, overlapChars: 0 }, ...o });
  const quietly = async <T>(fn: () => Promise<T>): Promise<[T, string[]]> => {
    const realWarn = console.warn, warned: string[] = [];
    console.warn = (m: unknown) => { warned.push(String(m)); };
    try { return [await fn(), warned]; } finally { console.warn = realWarn; }
  };

  await check("people are numbered over the whole document", async () => {
    service = peopleService({ people: PEOPLE });
    const text = twoParts();
    const r = await tokenized(text);
    assert.equal(r.cloud!.chunks!.length, 2);
    // One row per (part, name) with the part's number for it, and nothing
    // else (rules-engine#247). This gateway ignores the parts, as one before
    // #247 does, and numbers the names alone.
    assert.deepEqual(service.grouped, [{
      names: ["Jan Peeters", "Peeters", "Marie Peeters", "Peeters", "Jan Peeters"],
      parts: [0, 0, 1, 1, 1],
      groups: [1, 1, 1, 1, 1],
    }]);
    assert.equal(service.groupHeaders[0].get("Idempotency-Key"), null);
    const byName = new Map<string, Set<number | undefined>>();
    for (const d of names(r) as Array<{ text: string; entity?: number }>) {
      byName.set(d.text, (byName.get(d.text) ?? new Set()).add(d.entity));
    }
    assert.deepEqual(Object.fromEntries([...byName].map(([k, v]) => [k, [...v]])),
      { "Jan Peeters": [1], Peeters: [2], "Marie Peeters": [3] });
    const tokens = r.redactedText.match(/PERSON_NAME_[A-Z0-9]{4}[a-z]+/g) ?? [];
    const jan = tokens.filter(t => r.tokens[t] === "Jan Peeters");
    const peeters = tokens.filter(t => r.tokens[t] === "Peeters");
    assert.equal(jan.length, 2);
    assert.equal(new Set(jan).size, 1);
    assert.notEqual(peeters[0].slice(0, -1), jan[0].slice(0, -1));
    assert.equal(restore(r.redactedText, r.tokens), text);
  });

  await check("a name is sent once per part, the overlap included", async () => {
    service = new Service({ entity: true });
    await redact(documentText(), { tokenize: true });
    const total = service.sent.length;
    assert.deepEqual(service.grouped, [{
      names: Array(total).fill(NAME), parts: [...Array(total).keys()], groups: Array(total).fill(1),
    }]);
  });

  // What the model numbers in each part of twoParts() (rules-engine#247):
  // part 0's "Peeters" is Jan, part 1's is Marie.
  const PART_NUMBERS = [{ "Jan Peeters": 1, Peeters: 1 }, { "Marie Peeters": 1, Peeters: 1, "Jan Peeters": 2 }];
  const personEntities = (r: { detections: Array<{ entityType: string; start: number; text?: string; entity?: number }> },
    text: string) => {
    const half = text.indexOf("\n\n");
    return names(r).map((d) => {
      const p = d as { start: number; text: string; entity?: number };
      return [p.text, p.start > half, p.entity ?? null];
    }).sort((a, b) => String(a).localeCompare(String(b)));
  };

  await check("each part's grouping is sent and every span takes its row's number", async () => {
    service = peopleService({ entity: PART_NUMBERS, rows: {
      [JSON.stringify([0, "Jan Peeters"])]: 1, [JSON.stringify([0, "Peeters"])]: 1,
      [JSON.stringify([1, "Marie Peeters"])]: 2, [JSON.stringify([1, "Peeters"])]: 2,
      [JSON.stringify([1, "Jan Peeters"])]: 1 } });
    const text = twoParts();
    const r = await tokenized(text);
    assert.deepEqual(service.grouped, [{
      names: ["Jan Peeters", "Peeters", "Marie Peeters", "Peeters", "Jan Peeters"],
      parts: [0, 0, 1, 1, 1],
      groups: [1, 1, 1, 1, 2],
    }]);
    assert.deepEqual(personEntities(r, text), [
      ["Jan Peeters", false, 1], ["Jan Peeters", true, 1], ["Marie Peeters", true, 2],
      ["Peeters", false, 1], ["Peeters", true, 2]]);
    // The tokens follow: part 0's Peeters shares Jan's id, part 1's Marie's.
    const ids = new Map<string, Set<string>>();
    for (const [token, value] of Object.entries(r.tokens)) {
      ids.set(value, (ids.get(value) ?? new Set()).add(token.match(/PERSON_NAME_[A-Z0-9]{4}/)![0]));
    }
    assert.equal(ids.get("Peeters")!.size, 2);
    assert.deepEqual(ids.get("Peeters"), new Set([...ids.get("Jan Peeters")!, ...ids.get("Marie Peeters")!]));
    assert.equal(restore(r.redactedText, r.tokens), text);
  });

  await check("each part's names go as bases and the document gets the service's people", async () => {
    service = peopleService({
      entity: PART_NUMBERS,
      named: [{ 1: "Jan Peeters" }, { 1: "Marie Peeters", 2: "Jan Peeters" }],
      rows: {
        [JSON.stringify([0, "Jan Peeters"])]: 1, [JSON.stringify([0, "Peeters"])]: 1,
        [JSON.stringify([1, "Marie Peeters"])]: 2, [JSON.stringify([1, "Peeters"])]: 2,
        [JSON.stringify([1, "Jan Peeters"])]: 1 },
      groupNamed: [{ entity: 1, name: "Jan Peeters" }, { entity: 2, name: "Marie Peeters" }],
    });
    const text = twoParts();
    const r = await tokenized(text);
    assert.deepEqual((service.grouped[0] as { bases?: unknown }).bases,
      ["Jan Peeters", "Jan Peeters", "Marie Peeters", "Marie Peeters", "Jan Peeters"]);
    assert.deepEqual(r.people!.map(p => [p.entity, p.name]), [[1, "Jan Peeters"], [2, "Marie Peeters"]]);
    const [jan, marie] = r.people!.map(p => p.token);
    assert.equal(restore(r.redactedText, r), text);
    assert.equal(restore(`Groeten aan ${jan}b en ${marie}b.`, r), "Groeten aan Jan Peeters en Marie Peeters.");
  });

  await check("without names from the parts no bases are sent", async () => {
    service = peopleService({ entity: PART_NUMBERS });
    const r = await tokenized(twoParts());
    assert.ok(!("bases" in (service.grouped[0] as object)));
    assert.deepEqual(r.people, []);
  });

  await check("a gateway refusing the parts gets the names alone", async () => {
    service = peopleService({ entity: PART_NUMBERS, partsStatus: 422, people: PEOPLE });
    const text = twoParts();
    const [r, warned] = await quietly(() => tokenized(text));
    assert.deepEqual(warned, []);
    assert.deepEqual(service.grouped.map(b => Object.keys(b as object).sort()), [["groups", "names", "parts"], ["names"]]);
    assert.deepEqual(service.grouped[1], { names: ["Jan Peeters", "Peeters", "Marie Peeters"] });
    assert.deepEqual(personEntities(r, text), [
      ["Jan Peeters", false, 1], ["Jan Peeters", true, 1], ["Marie Peeters", true, 3],
      ["Peeters", false, 2], ["Peeters", true, 2]]);
  });

  await check("more rows than the endpoint takes go as names alone", async () => {
    // 700 people in each of three parts: 2,100 rows, 700 names.
    const people = Array.from({ length: 700 }, (_, i) => `P${String(i).padStart(4, "0")}`);
    const part = people.join(" ") + ".";
    service = new Service({ find: people, entity: true });
    await redact([part, part, part].join("\n\n"),
      { tokenize: true, chunking: { maxChars: part.length + 2, overlapChars: 0 } });
    assert.equal(service.sent.length, 3);
    assert.deepEqual(service.grouped, [{ names: people }]);
  });

  await check("parts and groups come together, with one entry per name", async () => {
    const { CloudClient } = await import("../cloud/client.js");
    const client = new CloudClient({ apiKey: "erk_test", baseUrl: "https://api.test" });
    await assert.rejects(client.groupPeople(["Jan"], { parts: [0] }), /come together/);
    await assert.rejects(client.groupPeople(["Jan", "Piet"], { parts: [0], groups: [1] }), /one entry per name/);
  });

  interface PeopleCase { id: string; parts: Array<Array<[string, number | null]>>;
    names?: Array<Record<string, string>>; request: unknown; entity: number[]; numbered: number[][] }
  const PEOPLE_CASES: PeopleCase[] = JSON.parse(
    readFileSync(new URL("../../../conformance/people_group.json", import.meta.url), "utf8"),
  ).cases;
  for (const c of PEOPLE_CASES) {
    await check(`both SDKs ask for the same people grouping: ${c.id}`, async () => {
      const { peopleRequest, peopleByRow } = await import("../cloud/chunking.js");
      const names = c.names?.map(d => new Map(Object.entries(d).map(([n, v]) => [Number(n), v])));
      const body = peopleRequest(c.parts, names);
      assert.deepEqual(body, c.request);
      const numbers = peopleByRow(body, c.entity);
      assert.deepEqual(c.parts.map((spans, i) => spans.map(([n]) => numbers.get(JSON.stringify([i, n])))), c.numbered);
    });
  }

  for (const failure of [{ groupStatus: 404 }, { groupStatus: 500 }, { groupUnreachable: true }]) {
    await check(`without the grouping names are labelled by exact text: ${JSON.stringify(failure)}`, async () => {
      service = peopleService(failure);
      const text = twoParts();
      const [r, warned] = await quietly(() => tokenized(text));
      assert.ok(warned.some(w => w.includes("numbered across the parts")));
      const people = names(r) as Array<{ entity?: number }>;
      assert.ok(people.length > 0 && people.every(d => d.entity === undefined));
      const tokens = r.redactedText.match(/PERSON_NAME_[A-Z0-9]{4}(?![A-Z0-9a-z])/g) ?? [];
      assert.equal(tokens.length, people.length);
      assert.equal(new Set(tokens).size, 3);
      assert.equal(restore(r.redactedText, r.tokens), text);
    });
  }

  for (const o of [{ groupNames: false }, { tokenize: false }]) {
    await check(`no grouping without tokenize and groupNames: ${JSON.stringify(o)}`, async () => {
      service = peopleService();
      await tokenized(twoParts(), o);
      assert.deepEqual(service.grouped, []);
    });
  }

  await check("keyed ids of a split document equal those of the whole", async () => {
    const tokenKey = "test-key-0123456789abcdef";
    service = peopleService({ people: PEOPLE });
    const text = twoParts();
    const split = await tokenized(text, { tokenKey });
    // The same document sent whole, with the service numbering it the same way.
    const spans: Array<[number, number, string]> = [];
    for (const n of ["Marie Peeters", "Jan Peeters", "Peeters"]) {
      for (let at = text.indexOf(n); at >= 0; at = text.indexOf(n, at + 1)) {
        if (!spans.some(([s, e]) => s <= at && at < e)) spans.push([at, at + n.length, n]);
      }
    }
    service = new Service();
    service.handle = () => new Response(JSON.stringify({
      job_id: "job-whole", status: "succeeded", redacted_text: text, unlocated: [],
      entities: spans.map(([start, end, n]) => ({ start, end, text: n, type: "PERSON_NAME", source: "model",
        entity: PEOPLE[n as keyof typeof PEOPLE] })),
    }), { status: 200, headers: { "Content-Type": "application/json" } });
    const whole = await redact(text, { tokenize: true, tokenKey, chunking: "off" });
    assert.equal(split.redactedText, whole.redactedText);
  });

  await check("a document sent whole is not grouped", async () => {
    service = peopleService();
    await redact(`Mail ${NAME} over de afspraak.`, { tokenize: true });
    assert.deepEqual(service.grouped, []);
  });

  for (const c of CASES) {
    await check(`both SDKs cut at the same places: ${c.id}`, () => {
      assert.deepEqual(plan(c.text, c.protected, c.max_chars, c.overlap), c.expect);
    });
  }

  console.log(`\n${passed} passed, ${failures.length} failed`);
  if (failures.length > 0) {
    console.log("\nFAILURES:");
    for (const f of failures) console.log(`  - ${f}`);
    process.exit(1);
  }
})();
