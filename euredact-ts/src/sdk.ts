import { hmacSha256, randomIndex } from "./platform.js";

import { ResultCache } from "./cache.js";
import { normalize, mapOffsetToOriginal } from "./normalizer.js";
import { RuleEngine, validateCustomPattern } from "./rules/engine.js";
import { DocumentContext } from "./rules/context.js";
import { weightsToRanking } from "./rules/evidence.js";
import { registryGeneration } from "./rules/bicRegistry.js";
import { DetectionSource, EntityType, canonicalType, type CustomPattern, type CustomValidator, type Detection, type Exemption, type Person, type RedactResult, type Review } from "./types.js";
import type { ChunkingOptions, PeopleRequest } from "./cloud/chunking.js";

const DATE_TYPES = new Set<EntityType | string>([EntityType.DOB, EntityType.DATE_OF_DEATH]);

/** Returns the label that replaces `det`; `slice` is the exact text it covers. */
type LabelFor = (det: Detection, slice: string) => string;

/**
 * Splice a label over every detection and return the masked text.
 *
 * `detections` must be sorted by `(start, -end)`.
 *
 * Labels are resolved right-to-left because the referential mapper numbers
 * each entity type in call order, and that order is part of the output
 * contract. The string itself is then assembled in a single forward pass:
 * rebuilding it per detection copied the whole document each time, which is
 * O(document x detections) — 1.68 s of pure copying on a 1 MB document with
 * 15,000 detections, versus 2 ms here.
 *
 * Spans from the rule engine are deduplicated and non-overlapping. Spans from
 * elsewhere (the cloud service) may overlap, with different types over the
 * same characters. Spans sharing a character form one region, masked whole
 * under one label (rules-engine#139): masking each span on its own either
 * leaked a tail or split one value over two labels. `labelFor` then receives
 * the detection whose type names the region (see `regionLabelSource`),
 * carrying the region's extent and text.
 */
export function applyReplacements(text: string, detections: Detection[], labelFor: LabelFor): string {
  const regions: Array<[Detection[], number, number]> = [];
  for (const det of detections) {
    if (det.end <= det.start) continue;
    const last = regions[regions.length - 1];
    if (last !== undefined && det.start < last[2]) {
      last[0].push(det);
      last[2] = Math.max(last[2], det.end);
    } else {
      regions.push([[det], det.start, det.end]);
    }
  }

  const labels: string[] = new Array(regions.length);
  for (let i = regions.length - 1; i >= 0; i--) {
    const [group, start, end] = regions[i];
    let det = group.length === 1 ? group[0] : regionLabelSource(group, start, end);
    if (det.start !== start || det.end !== end) det = { ...det, start, end, text: text.slice(start, end) };
    labels[i] = labelFor(det, text.slice(start, end));
  }

  const parts: string[] = [];
  let pos = 0;
  for (let i = 0; i < regions.length; i++) {
    const [, start, end] = regions[i];
    parts.push(text.slice(pos, start), labels[i]);
    pos = end;
  }
  parts.push(text.slice(pos));
  return parts.join("");
}

/**
 * Special-category types (GDPR Art. 9). When one of these and another type
 * cover the same text, the placeholder names the other one, so the mask does
 * not disclose the category (canon cross-cutting rule 17, rules-engine#139).
 */
const SENSITIVE_TYPES: ReadonlySet<string> = new Set(["MEDICAL_CONDITION", "SENSITIVE_ATTRIBUTE", "BIOMETRIC_REF"]);

/**
 * The detection whose type labels the region `[start, end)`: a span covering
 * the whole region first, then a non-sensitive type, then the longest span,
 * the earliest, and the type name, so the choice does not depend on the order
 * the service listed the spans in.
 */
function regionLabelSource(region: Detection[], start: number, end: number): Detection {
  const key = (d: Detection): [number, number, number, number, string] => {
    const name = String(d.entityType);
    return [d.start <= start && d.end >= end ? 0 : 1, SENSITIVE_TYPES.has(name) ? 1 : 0, -(d.end - d.start), d.start, name];
  };
  let best = region[0];
  let bestKey = key(best);
  for (const d of region.slice(1)) {
    const k = key(d);
    for (let i = 0; i < k.length; i++) {
      if (k[i] === bestKey[i]) continue;
      if (k[i] < bestKey[i]) { best = d; bestKey = k; }
      break;
    }
  }
  return best;
}

/**
 * One label in the text sent to the cloud tier: where it sits in the masked
 * text, and the extent of the original it replaced —
 * `[maskedStart, maskedEnd, start, end]`.
 */
export type WireLabel = [number, number, number, number];

/**
 * Bracket-mask `text` and record where each label landed.
 *
 * Returns what is sent to the cloud tier, plus one `WireLabel` per label.
 * Everything between labels is copied unchanged, so the labels are all it
 * takes to carry an offset from the masked text back to the original.
 *
 * Always `[TYPE]`, whatever label scheme the caller asked for. That is the
 * syntax the model was trained on, where a placeholder means "already handled,
 * do not list it". A token or a numbered label would be read as ordinary text,
 * so the format on the wire is a model contract and not an output option.
 */
/** @internal Shared with cloud/batches.ts. */
export function maskForCloud(text: string, detections: Detection[]): [string, WireLabel[]] {
  const parts: string[] = [];
  const labels: WireLabel[] = [];
  let pos = 0;
  let out = 0;
  for (const det of detections) {
    const start = Math.max(det.start, pos);
    if (det.end <= start) continue;
    const label = `[${det.entityType}]`;
    out += start - pos;
    parts.push(text.slice(pos, start), label);
    labels.push([out, out + label.length, start, det.end]);
    out += label.length;
    pos = det.end;
  }
  parts.push(text.slice(pos));
  return [parts.join(""), labels];
}

/** Index of the last label starting at or before `offset` — strictly before
 *  when `strict` — or -1. */
function labelBefore(labels: WireLabel[], offset: number, strict: boolean): number {
  let lo = 0;
  let hi = labels.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (strict ? labels[mid][0] < offset : labels[mid][0] <= offset) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

/**
 * Carry the service's spans from the masked text onto the original.
 *
 * The service only ever saw `masked`, so its offsets index that. An offset in
 * copied text shifts by whatever the labels before it added or removed. An
 * offset inside a label has no counterpart in the original, so it snaps
 * outward to the edge of the value the label replaced: an address the model
 * reports around `[POSTAL_CODE]` covers the postal code, never half of it.
 * Over-masking is the safe direction.
 *
 * A span lying wholly inside one label describes the label, not the document.
 * It is dropped; the local detection behind the label stands.
 *
 * Throws `Unplaceable` when a span does not match the text that was sent. Such
 * a span cannot be placed, and masking where it points would cover the wrong
 * characters and leave the right ones in the clear.
 */
/** @internal Shared with cloud/batches.ts. */
export function ontoOriginal(
  spans: Detection[],
  masked: string,
  text: string,
  labels: WireLabel[],
  Unplaceable: new (message: string) => Error,
): Detection[] {
  const placed: Detection[] = [];
  for (const span of spans) {
    if (
      !(0 <= span.start && span.start <= span.end && span.end <= masked.length) ||
      masked.slice(span.start, span.end) !== span.text
    ) {
      throw new Unplaceable(
        "span offsets do not match the text that was sent; cannot place the " +
        "service's detections in the document",
      );
    }
    if (span.start === span.end) continue;

    let start = span.start;
    let at = labelBefore(labels, span.start, false);
    if (at >= 0) {
      const [, maskedEnd, origStart, origEnd] = labels[at];
      if (span.end <= maskedEnd) continue;
      start = span.start < maskedEnd ? origStart : origEnd + span.start - maskedEnd;
    }

    let end = span.end;
    at = labelBefore(labels, span.end, true);
    if (at >= 0) {
      const [, maskedEnd, , origEnd] = labels[at];
      end = origEnd + Math.max(0, span.end - maskedEnd);
    }

    placed.push({ ...span, start, end, text: text.slice(start, end) });
  }
  return placed;
}


/** A range of the masked text, as the range of the original it covers. */
function spanOntoOriginal(
  start: number, end: number, masked: string, text: string, labels: WireLabel[],
  Unplaceable: new (message: string) => Error,
): [number, number] {
  const probe: Detection = {
    entityType: "CHUNK", start, end, text: masked.slice(start, end),
    source: DetectionSource.CLOUD, country: null, confidence: null,
  };
  const placed = ontoOriginal([probe], masked, text, labels, Unplaceable);
  return placed.length ? [placed[0].start, placed[0].end] : [start, end];
}
/**
 * The review block's content flags and the types behind each, as the gateway
 * has them (euredact-inference core/confidence.py, CONTENT_FLAGS), pinned by
 * `conformance/review_flags.json`.
 * @internal Exported for the conformance test.
 */
export const CONTENT_FLAGS: Record<string, readonly string[]> = {
  health: ["MEDICAL_CONDITION", "HEALTH_INSURANCE"],
  special_category: ["SENSITIVE_ATTRIBUTE"],
  biometric: ["BIOMETRIC_REF"],
  identifiers: ["NATIONAL_ID", "PASSPORT", "TAX_ID", "SSN", "DRIVERS_LICENSE", "RESIDENCE_PERMIT"],
  financial: ["BANK_ACCOUNT", "CREDIT_CARD"],
};

/**
 * The kinds of data redacted in a result: the service's flags, and those of
 * every type redacted, the ones the local rules masked before the call
 * included. The service sees those only as placeholders, so it never flags
 * them (rules-engine#297). The table's flags in its order, then any service
 * flag it does not know, in the service's order.
 * @internal Exported for the conformance test.
 */
export function reviewFlags(service: readonly string[], types: Iterable<string>): string[] {
  const present = new Set(types);
  const known = Object.entries(CONTENT_FLAGS)
    .filter(([flag, members]) => service.includes(flag) || members.some(t => present.has(t)))
    .map(([flag]) => flag);
  return [...known, ...new Set(service.filter(f => !(f in CONTENT_FLAGS)))];
}

/**
 * `review` with {@link reviewFlags} over `detections`, the result's.
 * @internal Shared with cloud/batches.ts.
 */
export function withRedactedFlags(review: Review | null, detections: readonly Detection[]): Review | null {
  return review ? { ...review, flags: reviewFlags(review.flags, detections.map(d => String(d.entityType))) } : null;
}

/**
 * The service's review block with its uncertain spans in the original's
 * offsets, placed as every other cloud span is (rules-engine#178).
 * @internal Shared with cloud/batches.ts.
 */
export function reviewOntoOriginal(
  review: Review | null | undefined,
  masked: string,
  text: string,
  labels: WireLabel[],
  Unplaceable: new (message: string) => Error,
  // The caller's allowlists and excluded types, applied as to the detections:
  // a reviewer is not asked to look at what the caller said to leave alone
  // (rules-engine#203).
  keep?: (spans: Detection[]) => Detection[],
): Review | null {
  if (!review) return null;
  if (review.uncertain.length === 0) return review;
  const spans = ontoOriginal(review.uncertain, masked, text, labels, Unplaceable);
  return { ...review, uncertain: keep ? keep(spans) : spans };
}

/**
 * Characters a token suffix is drawn from. No vowels (and no Y), so a suffix
 * never spells a word; no 0/1/I/O, so it survives being read back by a person;
 * no underscore, so the type prefix stays unambiguous. A, E, U and Y were in it
 * until rules-engine#55, against this comment.
 */
// Written as its two halves: one literal of 28 letters and digits read as a
// hard-coded secret to the n8n package scanner, which lints the core bundled
// into the n8n node (rules-engine#242).
const TOKEN_CONSONANTS = "BCDFGHJKLMNPQRSTVWXZ";
const TOKEN_DIGITS = "23456789";
export const TOKEN_ALPHABET = TOKEN_CONSONANTS + TOKEN_DIGITS;
export const TOKEN_SUFFIX_LENGTH = 4;
const TOKEN_MAX_DRAWS = 100;

/**
 * Suffix length of a keyed token (`tokenize: true, tokenKey`, rules-engine#210).
 * A random token re-draws on a collision; a keyed one cannot without depending
 * on the rest of the document, so it is long enough never to need to.
 */
export const KEYED_TOKEN_SUFFIX_LENGTH = 12;
const KEYED_TOKEN_DOMAIN = new TextEncoder().encode("euredact-token-v1\u0000");
/**
 * Length of a keyed person form's tag (rules-engine#233). Two forms of one
 * person deriving one tag would throw; 26**5 is about 11.9 million.
 */
export const PERSON_FORM_TAG_LENGTH = 5;
const PERSON_FORM_ALPHABET = "abcdefghijklmnopqrstuvwxyz";
const PERSON_FORM_DOMAIN = new TextEncoder().encode("euredact-person-form-v1\u0000");
const MIN_TOKEN_KEY_BYTES = 16;

/** `key` as bytes (a string is UTF-8), refused if shorter than 16 bytes. */
export function tokenKeyBytes(key: string | Uint8Array): Uint8Array {
  let raw: Uint8Array;
  if (typeof key === "string") raw = new TextEncoder().encode(key);
  else if (key instanceof Uint8Array) raw = key;
  else throw new TypeError(`tokenKey must be a string or a Uint8Array, not ${typeof key}`);
  if (raw.length < MIN_TOKEN_KEY_BYTES) {
    throw new Error(
      `tokenKey must be at least ${MIN_TOKEN_KEY_BYTES} bytes: a short key makes the tokens guessable from a dictionary of candidate values`,
    );
  }
  return raw;
}

/**
 * The suffix of the keyed token for `value` of `entityType`: HMAC-SHA256 over
 * `euredact-token-v1 \0 TYPE \0 value` (UTF-8, as TextEncoder writes it), read
 * byte by byte into `TOKEN_ALPHABET` by rejection sampling. The Python SDK's
 * `keyed_token_suffix` derives the same characters from the same bytes.
 */
export function keyedTokenSuffix(key: Uint8Array, entityType: string, value: string): string {
  return keyedChars(key, KEYED_TOKEN_DOMAIN, entityType, value, TOKEN_ALPHABET, KEYED_TOKEN_SUFFIX_LENGTH);
}

/**
 * The lower-case tag of `value` as a keyed person form (rules-engine#233),
 * derived as `keyedTokenSuffix` is under its own domain
 * `euredact-person-form-v1`, into a-z: the same key and form give the same tag
 * in every call, so a token never stands for two forms. The Python SDK's
 * `keyed_form_tag` gives the same letters.
 */
export function keyedFormTag(key: Uint8Array, entityType: string, value: string): string {
  return keyedChars(key, PERSON_FORM_DOMAIN, entityType, value, PERSON_FORM_ALPHABET, PERSON_FORM_TAG_LENGTH);
}

function keyedChars(
  key: Uint8Array, domain: Uint8Array, entityType: string, value: string, alphabet: string, length: number,
): string {
  const enc = new TextEncoder();
  const type = enc.encode(entityType), val = enc.encode(value);
  const message = new Uint8Array(domain.length + type.length + 1 + val.length + 1);
  message.set(domain, 0);
  message.set(type, domain.length);
  message[domain.length + type.length] = 0;
  message.set(val, domain.length + type.length + 1);
  const size = alphabet.length;
  const limit = 256 - (256 % size);
  let out = "";
  for (let block = 0; out.length < length; block++) {
    message[message.length - 1] = block;
    for (const byte of hmacSha256(key, message)) {
      if (byte < limit) {
        out += alphabet[byte % size];
        if (out.length === length) break;
      }
    }
  }
  return out;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Maps each distinct PII value in one call to a reversible token.
 *
 * A token is `TYPE_XXXX`: the entity type, then `TOKEN_SUFFIX_LENGTH` random
 * characters from `TOKEN_ALPHABET`. The same value gets the same token within
 * the call, so relationships survive; across calls it gets a different one, so
 * two tokenized documents never reveal a shared value.
 *
 * Nothing is kept beyond the call. The mapping goes to the caller in
 * `RedactResult.tokens`, and only the caller can turn it back into text with
 * `restore()`.
 *
 * Tokens are also kept clear of any token-shaped string already in the
 * document. A caller that redacts an LLM's reply to a tokenized prompt has
 * exactly such a document, and a fresh token colliding with an old one would
 * make `restore()` put the wrong value back.
 */
/**
 * The letter of a person's `n`-th form: a ... z, then aa, ab, ... Lower case,
 * so it can never be read as part of the id, whose alphabet is upper case and
 * digits (rules-engine#233).
 */
export function formLetter(n: number): string {
  let letters = "";
  for (let k = n + 1; k > 0; k = Math.floor((k - 1) / 26)) {
    letters = String.fromCharCode(97 + ((k - 1) % 26)) + letters;
  }
  return letters;
}

export class TokenMapper {
  private byValue = new Map<string, string>();
  private taken = new Set<string>();
  /** Token -> original value, for `RedactResult.tokens`. */
  readonly tokens: Record<string, string> = {};

  /** A person's id, by type and entity (rules-engine#233). */
  private personId = new Map<string, string>();
  /** A person id's forms and their letters. */
  private letters = new Map<string, Map<string, string>>();

  /**
   * With a `key`, tokens are derived, not drawn (rules-engine#210). A span the
   * service marked as one person (`Detection.entity`) is labelled by the
   * person: one id, then a lower-case letter per surface form in order of
   * first appearance (`PERSON_NAME_K7Q2a`, `PERSON_NAME_K7Q2b`). The bare id
   * maps to the first form, so a reply that drops the letter still restores.
   * With a key, the id is derived from the person's first form and each
   * form's letters from the form itself (`keyedFormTag`), so a token means the
   * same form in every call and mappings from several calls can be merged
   * (rules-engine#233).
   */
  constructor(
    text: string,
    detections: Detection[],
    private readonly key: Uint8Array | null = null,
    // With groupNames off, the service's person numbers are ignored and every
    // value gets its own token, as before rules-engine#233.
    private readonly groupNames: boolean = true,
  ) {
    const types = [...new Set(detections.map(d => String(d.entityType)))].sort();
    if (types.length > 0) {
      const shaped = new RegExp(
        `(?:${types.map(escapeRegExp).join("|")})_[${TOKEN_ALPHABET}]{${TOKEN_SUFFIX_LENGTH}}`,
        "g",
      );
      for (const m of text.matchAll(shaped)) this.taken.add(m[0]);
    }
    // Labels are asked for right to left, so the order of a person's forms is
    // fixed here rather than by the calls.
    for (const d of [...detections].sort((a, b) => a.start - b.start || b.end - a.end)) {
      if (d.entity !== undefined && this.groupNames) this.personForm(d, text.slice(d.start, d.end));
    }
  }

  /** The token of the person `entity`, without a form letter; undefined for
   *  a person no span labelled. */
  personToken(entity: number): string | undefined {
    return this.personId.get(`${EntityType.PERSON_NAME}\u0000${entity}`);
  }

  /** The token of `value` as a form of the person `det` belongs to. */
  private personForm(det: Detection, value: string): string {
    const label = String(det.entityType);
    const person = `${label}\u0000${det.entity}`;
    let base = this.personId.get(person);
    if (base === undefined) {
      if (this.key !== null) {
        base = `${label}_${keyedTokenSuffix(this.key, label, value)}`;
        const holder = this.tokens[base];
        if (holder !== undefined && holder !== value) throw new Error(`two different ${label} values derived the same keyed token`);
      } else {
        base = this.draw(`${label}_`);
      }
      this.personId.set(person, base);
      if (this.tokens[base] === undefined) this.tokens[base] = value;
    }
    let forms = this.letters.get(base);
    if (forms === undefined) this.letters.set(base, forms = new Map());
    let letter = forms.get(value);
    if (letter === undefined) {
      if (this.key === null) {
        letter = formLetter(forms.size);
      } else {
        letter = keyedFormTag(this.key, label, value);
        if ([...forms.values()].includes(letter)) throw new Error(`two forms of one ${label} derived the same keyed tag`);
      }
      forms.set(value, letter);
      this.tokens[base + letter] = value;
    }
    return base + letter;
  }

  /** A fresh random token with `prefix`, clear of every token taken. */
  private draw(prefix: string): string {
    for (let draws = 0; draws < TOKEN_MAX_DRAWS; draws++) {
      let suffix = "";
      for (let i = 0; i < TOKEN_SUFFIX_LENGTH; i++) suffix += TOKEN_ALPHABET[randomIndex(TOKEN_ALPHABET.length)];
      const token = prefix + suffix;
      if (!this.taken.has(token)) {
        this.taken.add(token);
        return token;
      }
    }
    throw new Error(`could not mint a unique token with prefix ${JSON.stringify(prefix)} after ${TOKEN_MAX_DRAWS} draws`);
  }

  /** Return the token for `value`, minting one on first sight. */
  getToken = (det: Detection, value: string): string => {
    if (det.entity !== undefined && this.groupNames) return this.personForm(det, value);
    let token = this.byValue.get(value);
    if (token === undefined && this.key !== null) {
      const label = String(det.entityType);
      token = `${label}_${keyedTokenSuffix(this.key, label, value)}`;
      const holder = this.tokens[token];
      // Never put either value in the message.
      if (holder !== undefined && holder !== value) throw new Error(`two different ${label} values derived the same keyed token`);
      this.byValue.set(value, token);
      this.tokens[token] = value;
    } else if (token === undefined) {
      token = this.draw(`${det.entityType}_`);
      this.byValue.set(value, token);
      this.tokens[token] = value;
    }
    return token;
  };
}

/**
 * Where `restore` splits a text into sentences (rules-engine#248): at a line
 * break, and at whitespace after `.`, `!` or `?`. Deterministic rather than
 * linguistic: it only has to cut the reply and the redacted text alike. ASCII
 * whitespace only, as the Python SDK splits.
 */
const SENTENCE_BREAK = /(?<=[.!?])[ \t\n\r\f\v]+|\r\n|\n|\r/g;
const EDGE_SPACE = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
const FORM_LETTERS = /[a-z]+$/;

/** `text` cut into sentences and the breaks between them, alternately: joined
 *  again they are `text`. */
function sentences(text: string): string[] {
  const out: string[] = [];
  let pos = 0;
  for (const m of text.matchAll(SENTENCE_BREAK)) {
    out.push(text.slice(pos, m.index), m[0]);
    pos = m.index! + m[0].length;
  }
  out.push(text.slice(pos));
  return out;
}

/**
 * Each person token's name: its person's, from the service, or else the
 * fullest form the text writes (most words, the first on a tie). A person's
 * tokens are its id and the id with a form letter; every token of a person
 * maps to the one name.
 */
function personNames(tokens: Record<string, string>, people: Person[] | undefined): Record<string, string> {
  const ids = new Map<string, string[]>();
  for (const token of Object.keys(tokens)) {
    const bare = token.replace(FORM_LETTERS, "");
    if (bare !== token && bare in tokens) {
      if (!ids.has(bare)) ids.set(bare, []);
      ids.get(bare)!.push(token);
    }
  }
  const named = new Map((people ?? []).filter(p => p.token !== undefined && ids.has(p.token)).map(p => [p.token!, p.name]));
  const out: Record<string, string> = {};
  const words = (v: string) => v.split(/\s+/).filter(Boolean).length;
  for (const [bare, forms] of ids) {
    let name = named.get(bare);
    if (name === undefined) {
      for (const v of forms.map(t => tokens[t])) if (name === undefined || words(v) > words(name)) name = v;
    }
    for (const t of [bare, ...forms]) out[t] = name!;
  }
  return out;
}

/** What `restore()` needs of a `RedactResult`: a result is one (rules-engine#248). */
export interface RestoreSource {
  redactedText: string;
  tokens: Record<string, string>;
  people?: Person[];
}

/**
 * Put the original values back into `text`: what came back from wherever the
 * redacted text went, typically the reply an LLM wrote to the tokenized
 * prompt. Every occurrence of every token is replaced; a token an LLM glued to
 * other characters (`EMAIL_K7Q2s`) is still restored, since leaving a token
 * behind is the worse failure.
 *
 * The second argument is one of two things:
 *
 * - the `RedactResult` of the `redact(text, { tokenize: true })` call the text
 *   derives from. A sentence of `text` that the redacted text has word for
 *   word gets each value back exactly as it was. In a sentence the reply
 *   changed, a person's tokens, whichever form each stood for, all become the
 *   person's full name (`RedactResult.people`), or, when the service named no
 *   one, the fullest form the document writes. A model cannot know which form
 *   of a name fits a sentence it wrote itself (rules-engine#248).
 * - its `RedactResult.tokens` alone, as stored apart: every token gets its
 *   exact value back, wherever it stands.
 *
 * Either way, tokens are found in any case (`person_name_lk8sa`), and a
 * person's id followed by form letters the tokens do not have
 * (`PERSON_NAME_LK8Sz`) becomes the person's full name, as in a sentence the
 * reply changed, letters and all (rules-engine#295).
 *
 * Sentences are cut at line breaks and after `.`, `!` or `?` followed by
 * whitespace, in both texts alike, and compared with their surrounding
 * whitespace trimmed.
 */
export function restore(text: string, tokens: Record<string, string> | RestoreSource): string {
  const source = isRestoreSource(tokens) ? tokens : null;
  const mapping: Record<string, string> = source ? source.tokens : (tokens as Record<string, string>);
  const keys = Object.keys(mapping);
  if (keys.length === 0) return text;
  const names = personNames(mapping, source?.people);
  // A person's id followed by form letters it does not have (a model changed
  // or added one) is the person all the same (rules-engine#295).
  const bareIds = Object.keys(names).filter(t => !FORM_LETTERS.test(t)).sort((a, b) => b.length - a.length);
  // Longest first so a token that is a prefix of another (custom pattern names
  // allow it) cannot be matched short; an id with unknown letters comes after
  // the id's own forms and before the id alone. Any case matches, since a
  // model may change it (rules-engine#295). The replacement is a function so
  // `$&` and friends in the original values are literal.
  const alternatives: [number, string][] = keys.map(t => [t.length, escapeRegExp(t)]);
  for (const b of bareIds) alternatives.push([b.length + 0.5, escapeRegExp(b) + "[a-z]+"]);
  alternatives.sort((a, b) => b[0] - a[0]);
  const pattern = new RegExp(alternatives.map(a => a[1]).join("|"), "gi");
  const byLower = new Map<string, string>();
  for (const t of keys) if (!byLower.has(t.toLowerCase())) byLower.set(t.toLowerCase(), t);
  const value = (found: string, useNames: boolean): string => {
    const token = found in mapping ? found : byLower.get(found.toLowerCase());
    if (token !== undefined) return useNames ? names[token] ?? mapping[token] : mapping[token];
    const low = found.toLowerCase();
    return names[bareIds.find(b => low.startsWith(b.toLowerCase()))!];
  };
  if (!source || Object.keys(names).length === 0) return text.replace(pattern, m => value(m, false));
  const kept = new Set(sentences(source.redactedText).filter((_, i) => i % 2 === 0).map(s => s.replace(EDGE_SPACE, "")));
  const pieces = sentences(text);
  for (let i = 0; i < pieces.length; i += 2) {
    const exact = kept.has(pieces[i].replace(EDGE_SPACE, ""));
    pieces[i] = pieces[i].replace(pattern, m => value(m, !exact));
  }
  return pieces.join("");
}

/** A result, or anything shaped like one, rather than a bare token mapping. */
function isRestoreSource(value: unknown): value is RestoreSource {
  const v = value as Partial<RestoreSource> | null;
  return typeof v === "object" && v !== null && typeof v.redactedText === "string"
    && typeof v.tokens === "object" && v.tokens !== null && !Array.isArray(v.tokens);
}

/**
 * Types whose separators are presentational: the same identifier stays the
 * same value however it is spaced, hyphenated or dotted, so an allowlisted
 * IBAN is exempted whether the document writes NL91ABNA0417164300 or
 * NL91 ABNA 0417 1643 00 (issue rules-engine#15).
 *
 * Free-text types are deliberately absent: folding separators in an address
 * would make `jan.devries@acme.be` exempt `jandevries@acme.be`, a different
 * mailbox at most providers.
 */
const SEPARATOR_INSENSITIVE = new Set<EntityType | string>([
  EntityType.BANK_ACCOUNT, EntityType.BIC, EntityType.CREDIT_CARD,
  EntityType.PHONE, EntityType.VAT, EntityType.NATIONAL_ID, EntityType.SSN,
  EntityType.TAX_ID, EntityType.PASSPORT, EntityType.DRIVERS_LICENSE,
  EntityType.RESIDENCE_PERMIT, EntityType.HEALTH_INSURANCE,
  EntityType.CHAMBER_OF_COMMERCE, EntityType.IMEI, EntityType.VIN,
]);

/** Types carrying a domain an owner may want exempted wholesale. */
const DOMAIN_BEARING = new Set<EntityType | string>([EntityType.EMAIL, EntityType.URL]);

const SEPARATORS = /[\s.\-/()]+/g;

/**
 * Reject a bare string where a list of allowlisted values is expected.
 *
 * A string is iterable, so `allowlist: "ACME NV"` would become the
 * one-character entries "A", "C", ... — none of which is a whole detection, so
 * nothing is exempted and the caller's own name is redacted after all.
 */
function checkAllowlistArg(value: unknown, param = "allowlist"): void {
  if (typeof value === "string") {
    throw new TypeError(
      `${param} must be an array of values, not a bare string. ` +
      `Pass ${param}: ["${value}"] rather than ${param}: "${value}".`,
    );
  }
}

/**
 * The form an allowlist entry and a detected value are compared in. NFC
 * because the rule engine matches on NFC-normalised text while the document
 * may be NFD; lower-cased because an org name in a heading is the same org.
 */
function allowlistKey(value: string): string {
  return value.normalize("NFC").trim().toLowerCase();
}

/**
 * `allowlistKey` with presentational separators removed, prefixed so it
 * shares no key with an unfolded entry: in one keyspace an exact lookup found
 * other entries' folded forms, and folding applied to every type
 * (rules-engine#150).
 */
function foldedKey(value: string): string {
  return "\u0000" + allowlistKey(value).replace(SEPARATORS, "");
}

/** Comparison key -> the entry as the caller wrote it (for reporting). */
function normalizeAllowlist(values: string[] | null | undefined): Map<string, string> {
  checkAllowlistArg(values);
  const out = new Map<string, string>();
  for (const v of values ?? []) {
    if (!v || !v.trim()) continue;
    if (!out.has(allowlistKey(v))) out.set(allowlistKey(v), v);
    if (!out.has(foldedKey(v))) out.set(foldedKey(v), v);
  }
  return out;
}

/** Domain key -> the entry as written. A leading `@` or `.` is ignored. */
function normalizeDomains(values: string[] | null | undefined): Map<string, string> {
  checkAllowlistArg(values, "allowlistDomains");
  const out = new Map<string, string>();
  for (const v of values ?? []) {
    if (!v || !v.trim()) continue;
    const k = allowlistKey(v).replace(/^[@.]+/, "");
    if (k && !out.has(k)) out.set(k, v);
  }
  return out;
}

/** A URL's authority: after the scheme, up to "/", "?", "#" or a backslash. */
const URL_AUTHORITY = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)/;

/**
 * A URL's host, read as a browser reads it, the same in both SDKs: not what
 * follows the last "@" of the query (rules-engine#152), and not WHATWG `URL`,
 * which disagreed with the Python SDK on ports, IPv6 brackets and
 * international hosts (rules-engine#159). Kept as written, without punycode.
 */
function urlHost(url: string): string | null {
  const found = URL_AUTHORITY.exec(url);
  if (found === null) return null;
  let host = found[1].slice(found[1].lastIndexOf("@") + 1);
  host = host.startsWith("[") ? host.slice(1).split("]")[0] : host.split(":")[0];
  host = host.replace(/^\.+|\.+$/g, "");
  return host || null;
}

/** The domain an exemption rule would apply to, or null. @internal Exported for tests. */
export function domainOf(entityType: EntityType | string, value: string): string | null {
  if (!DOMAIN_BEARING.has(entityType)) return null;
  let v = allowlistKey(value);
  if (v.includes("://")) return urlHost(v);
  if (v.includes("@")) return v.slice(v.lastIndexOf("@") + 1).replace(/^[<[(]+|[>\])(),;:"']+$/g, "") || null;
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  return v.split("/")[0].split(":")[0].replace(/^[<[(]+|[>\])(),;:"']+$/g, "") || null;
}

/** The [rule, kind] exempting this detection, or null. */
function matchingRule(
  det: Detection,
  slice: string,
  allowed: Map<string, string>,
  domains: Map<string, string>,
): [string, "value" | "domain"] | null {
  // The value as the patterns read it too: an entry "0612345678" is the
  // full-width spelling of the same number (rules-engine#159).
  for (const candidate of [slice, det.text, normalize(det.text)[0]]) {
    if (!candidate) continue;
    const exact = allowed.get(allowlistKey(candidate));
    if (exact !== undefined) return [exact, "value"];
    if (SEPARATOR_INSENSITIVE.has(det.entityType)) {
      const folded = allowed.get(foldedKey(candidate));
      if (folded !== undefined) return [folded, "value"];
    }
    const host = domainOf(det.entityType, candidate);
    if (host) {
      for (const [owned, entry] of domains) {
        if (host === owned || host.endsWith("." + owned)) return [entry, "domain"];
      }
    }
  }
  return null;
}

/**
 * Split detections into those to redact and those the caller exempted.
 *
 * Whole span only: `euredact.be` as a *value* does not exempt
 * `joren@euredact.be`; that is what `allowlistDomains` is for.
 */
function applyAllowlist(
  text: string,
  detections: Detection[],
  allowed: Map<string, string>,
  domains: Map<string, string>,
): [Detection[], Exemption[]] {
  if (allowed.size === 0 && domains.size === 0) return [detections, []];
  const kept: Detection[] = [];
  const exempted: Exemption[] = [];
  for (const d of detections) {
    const hit = matchingRule(d, text.slice(d.start, d.end), allowed, domains);
    if (hit === null) kept.push(d);
    else exempted.push({
      entityType: d.entityType, start: d.start, end: d.end,
      text: text.slice(d.start, d.end), rule: hit[0], ruleKind: hit[1],
    });
  }
  return [kept, exempted];
}

/** Trimmed off what is left of a cloud span once an allowlisted value is cut out of it. */
const CUT_TRIM = new Set(" \t\r\n,;:.-–—/|()[]{}\"'„“”«»");

/**
 * Cut every allowlisted value out of the cloud tier's spans. The allowlist
 * matches a detection whole, which suits the rules engine's value-shaped
 * spans but not the model's: in "ACME NV Brussel" the allowlisted "ACME NV"
 * was masked with the rest (rules-engine#141). It is cut out, as a whole
 * word, and the rest stays masked under the span's type; the cut is recorded
 * as a "value" exemption.
 */
function cutAllowlisted(
  text: string, detections: Detection[], allowed: Map<string, string>,
): [Detection[], Exemption[]] {
  if (allowed.size === 0) return [detections, []];
  const entries = [...new Set(allowed.values())]
    .sort((a, b) => b.trim().length - a.trim().length || (a < b ? -1 : a > b ? 1 : 0));
  const patterns = entries.map(entry => [entry, new RegExp(
    "(?<![\\p{L}\\p{M}\\p{N}_])" + escapeRegExp(entry.trim().normalize("NFC")) + "(?![\\p{L}\\p{M}\\p{N}_])", "giu",
  )] as const);
  const kept: Detection[] = [];
  const exempted: Exemption[] = [];
  for (const d of detections) {
    // The text up to the span's end, searched from its start: as Python's
    // finditer(text, start, end), the lookbehind sees the character before the
    // span and the lookahead nothing after it (rules-engine#151).
    const upToEnd = text.slice(0, d.end);
    const cuts: Array<[number, number, string]> = [];
    for (const [entry, pattern] of patterns) {
      pattern.lastIndex = d.start;
      for (let m = pattern.exec(upToEnd); m !== null; m = pattern.exec(upToEnd)) {
        const s = m.index, e = s + m[0].length;
        if (!cuts.some(([cs, ce]) => s < ce && cs < e)) cuts.push([s, e, entry]);
        if (m[0].length === 0) pattern.lastIndex++;
      }
    }
    if (cuts.length === 0) { kept.push(d); continue; }
    cuts.sort((x, y) => x[0] - y[0]);
    let pos = d.start;
    for (const [start, end, entry] of [...cuts, [d.end, d.end, ""] as [number, number, string]]) {
      let a = pos, b = start;
      while (a < b && CUT_TRIM.has(text[a])) a++;
      while (b > a && CUT_TRIM.has(text[b - 1])) b--;
      if (/[\p{L}\p{N}]/u.test(text.slice(a, b))) kept.push({ ...d, start: a, end: b, text: text.slice(a, b) });
      if (entry) exempted.push({
        entityType: d.entityType, start, end, text: text.slice(start, end), rule: entry, ruleKind: "value",
      });
      pos = end;
    }
  }
  return [kept, exempted];
}

const KNOWN_TYPES = new Set<string>(Object.values(EntityType) as string[]);

/**
 * The entity types a caller asked to leave in the text, by canonical name.
 *
 * Names are matched case-insensitively and legacy names resolve (`IBAN` is
 * `BANK_ACCOUNT`, `CREDENTIAL` is `SECRET`). A custom pattern's name counts
 * once it is registered. Anything else throws: a typo in a type meant to be
 * switched off would otherwise switch nothing off (rules-engine#125).
 */
export function normalizeExcludeTypes(
  values: unknown, customNames: ReadonlySet<string> = new Set(), param = "excludeTypes",
): Set<string> {
  const out = new Set<string>();
  if (values === null || values === undefined) return out;
  checkAllowlistArg(values, param);
  for (const v of values as unknown[]) {
    if (typeof v !== "string") {
      throw new TypeError(`${param} entries must be type names, not ${typeof v}`);
    }
    if (customNames.has(v)) { out.add(v); continue; }
    const name = canonicalType(v);
    if (!KNOWN_TYPES.has(name)) {
      throw new Error(
        `unknown entity type ${JSON.stringify(v)} in ${param}. Known types: ` +
        [...KNOWN_TYPES].sort().join(", ") +
        (customNames.size ? `; custom patterns: ${[...customNames].sort().join(", ")}` : ""),
      );
    }
    out.add(name);
  }
  return out;
}

/**
 * Split off the detections of the types the caller excluded. Applied to each
 * span's final type, after ranking: dropping an excluded type's candidates
 * earlier would let the next-best type claim the same span.
 */
function applyTypeExclusion(
  text: string, detections: Detection[], excluded: ReadonlySet<string>,
): [Detection[], Exemption[]] {
  if (excluded.size === 0) return [detections, []];
  const kept: Detection[] = [];
  const exempted: Exemption[] = [];
  for (const d of detections) {
    const name = String(d.entityType);
    if (excluded.has(name)) {
      exempted.push({
        entityType: d.entityType, start: d.start, end: d.end,
        text: text.slice(d.start, d.end), rule: name, ruleKind: "type",
      });
    } else kept.push(d);
  }
  return [kept, exempted];
}

/** Allowlist and allow patterns first, then excluded types; in text order. */
function exempt(
  text: string, detections: Detection[], allowed: Map<string, string>,
  domains: Map<string, string>, excluded: ReadonlySet<string>,
  patterns: AllowPattern[] = [],
): [Detection[], Exemption[]] {
  const [afterValues, byValue] = applyAllowlist(text, detections, allowed, domains);
  const [afterPatterns, byPattern] = applyAllowPatterns(text, afterValues, patterns);
  const [kept, byType] = applyTypeExclusion(text, afterPatterns, excluded);
  const exempted = [...byValue, ...byPattern, ...byType];
  if ([byValue, byPattern, byType].filter((x) => x.length).length > 1) {
    exempted.sort((a, b) => a.start - b.start || b.end - a.end);
  }
  return [kept, exempted];
}

/** An allow pattern as the caller wrote it, and anchored for a whole match. */
type AllowPattern = [string, RegExp];

/**
 * The caller's allow patterns, checked and compiled (rules-engine#221).
 * Screened like a custom pattern: a pattern that can backtrack
 * catastrophically would run on every detection of every call.
 */
function compileAllowPatterns(values: unknown): AllowPattern[] {
  if (values === null || values === undefined) return [];
  checkAllowlistArg(values, "allowPatterns");
  const out: AllowPattern[] = [];
  for (const v of values as unknown[]) {
    if (typeof v !== "string") throw new TypeError(`allowPatterns entries must be strings, not ${typeof v}`);
    validateCustomPattern(v);
    out.push([v, new RegExp(`^(?:${v})$`, "u")]);
  }
  return out;
}

/** Split off the detections whose whole text an allow pattern matches. */
function applyAllowPatterns(
  text: string, detections: Detection[], patterns: AllowPattern[],
): [Detection[], Exemption[]] {
  if (patterns.length === 0) return [detections, []];
  const kept: Detection[] = [];
  const exempted: Exemption[] = [];
  for (const d of detections) {
    const value = text.slice(d.start, d.end);
    const hit = patterns.find(([, rx]) => rx.test(value));
    if (hit === undefined) kept.push(d);
    else exempted.push({ entityType: d.entityType, start: d.start, end: d.end, text: value, rule: hit[0], ruleKind: "pattern" });
  }
  return [kept, exempted];
}

const MASK_STYLES = ["label", "mask", "partial"];
/** How many letters and digits "partial" shows of an identifier, and how many
 *  it must have for any to be shown. */
const PARTIAL_VISIBLE = 4;
const PARTIAL_MINIMUM = 8;
/** Identifiers: the types "mask" and "partial" mask in their own format, and
 *  whose last four "partial" shows, as a card's or an account's ending is
 *  printed so people can recognise it. Every other value is masked as a fixed
 *  shape that tells nothing of its length (rules-engine#293). */
const IDENTIFIER_TYPES = new Set([
  "CREDIT_CARD", "BANK_ACCOUNT", "IBAN", "PHONE", "NATIONAL_ID", "SSN", "TAX_ID",
  "VAT", "PASSPORT", "DRIVERS_LICENSE", "RESIDENCE_PERMIT", "HEALTH_INSURANCE",
  "HEALTHCARE_PROVIDER", "CHAMBER_OF_COMMERCE", "INTERNAL_ID", "IMEI", "VIN",
]);

/** A value that is no identifier, masked as a fixed shape: `*****`, or
 *  `*****@***.**` for an e-mail address, whatever its length. */
function maskedWhole(kind: string, c: string): string {
  return kind === "EMAIL" ? `${c.repeat(5)}@${c.repeat(3)}.${c.repeat(2)}` : c.repeat(5);
}
const ALNUM = /[\p{L}\p{N}]/u;

function countAlnum(value: string): number {
  let n = 0;
  for (const c of value) if (ALNUM.test(c)) n++;
  return n;
}

/** `value` with every letter and digit but the last `visible` replaced. */
function maskedValue(value: string, char: string, visible: number): string {
  let remaining = countAlnum(value);
  let out = "";
  for (const c of value) {
    if (ALNUM.test(c)) {
      out += remaining <= visible ? c : char;
      remaining--;
    } else {
      out += c;
    }
  }
  return out;
}

/** Refuse a masking option the caller cannot have meant (rules-engine#218). */
function checkMasking(options: Pick<RedactOptions, "maskStyle" | "maskChar" | "replacement">): void {
  const { maskStyle, maskChar, replacement } = options;
  if (maskStyle !== null && maskStyle !== undefined && !MASK_STYLES.includes(maskStyle)) {
    throw new Error(`unknown maskStyle ${JSON.stringify(maskStyle)}; expected one of ${MASK_STYLES.map((s) => JSON.stringify(s)).join(", ")}`);
  }
  if (maskChar !== null && maskChar !== undefined && (typeof maskChar !== "string" || [...maskChar].length !== 1)) {
    throw new Error("maskChar must be a single character");
  }
  if (replacement !== null && replacement !== undefined && typeof replacement !== "function") {
    throw new TypeError("replacement must be a function of the Detection");
  }
  if (maskChar !== null && maskChar !== undefined && (maskStyle ?? "label") === "label"
      && (replacement === null || replacement === undefined)) {
    throw new Error("maskChar applies to maskStyle 'mask' or 'partial'");
  }
}

/** What `POST /v1/people/group` accepts (rules-engine#233). */
const GROUP_MAX_NAMES = 2_000;
const GROUP_MAX_NAME_CHARS = 200;

/**
 * Number the people of a document sent in parts over the whole document.
 * Each part numbers its own people. `body` has a row per (part, name) with the
 * part's number for it (`peopleRequest` in cloud/chunking);
 * `POST /v1/people/group` keeps each part's grouping and joins the parts, and
 * answers one number per row (rules-engine#247), and the people of the
 * document by name (rules-engine#248). A gateway that refuses the
 * parts (422), or more rows than the endpoint takes, gets the distinct names
 * alone, numbered as the service numbers a document sent whole
 * (rules-engine#233). When that fails too (a gateway without the endpoint, an
 * error after retries, too many names) the answer is null: the person spans
 * get no number, so they are labelled by exact text, with a warning.
 */
async function numberPeopleOverParts(
  body: PeopleRequest,
  client: Pick<CloudTransport, "groupPeople">,
  cloudError: new (...args: never[]) => Error,
): Promise<{ entity: number[]; people: Person[] } | null> {
  const rows = body.names;
  const names = [...new Set(rows)];
  let reason: string;
  // The limit counts characters as the service does: code points.
  if (names.length > GROUP_MAX_NAMES || names.some(n => [...n].length > GROUP_MAX_NAME_CHARS)) {
    reason = `over ${GROUP_MAX_NAMES} names, or a name over ${GROUP_MAX_NAME_CHARS} characters`;
  } else {
    try {
      if (rows.length <= GROUP_MAX_NAMES) {
        try {
          return await client.groupPeople(rows, {
            parts: body.parts, groups: body.groups, ...(body.bases ? { bases: body.bases } : {}),
          });
        } catch (e) {
          // eslint-disable-next-line @n8n/community-nodes/require-node-api-error -- n8n's linter (rules-engine#286): library code: the SDK's own error, which the n8n node converts to a NodeApiError or NodeOperationError
          if (!(e instanceof cloudError) || (e as { status?: number }).status !== 422) throw e;
        }
      }
      const got = await client.groupPeople(names);
      const number = new Map(names.map((n, i) => [n, got.entity[i]]));
      return { entity: rows.map(n => number.get(n)!), people: got.people };
    } catch (e) {
      // eslint-disable-next-line @n8n/community-nodes/require-node-api-error -- n8n's linter (rules-engine#286): library code: the SDK's own error, which the n8n node converts to a NodeApiError or NodeOperationError
      if (!(e instanceof cloudError)) throw e;
      reason = e.message;
    }
  }
  // eslint-disable-next-line no-console -- n8n's linter (rules-engine#286): the SDK's documented warning; the n8n node's build drops console calls
  console.warn(
    `[euredact] the people of a document sent in parts could not be numbered across the parts ` +
    `(${reason}); its names are labelled by exact text`,
  );
  return null;
}

/** Two label schemes for the same spans cannot both apply. */
function checkLabelOptions(options: RedactOptions): void {
  if (options.tokenize && options.referentialIntegrity) {
    throw new Error(
      "tokenize and referentialIntegrity are two label schemes for the same spans; pass one of them",
    );
  }
  if (options.tokenKey !== undefined) {
    if (!options.tokenize) throw new Error("tokenKey applies to tokenize: true only");
    tokenKeyBytes(options.tokenKey);
  }
  if (options.groupNames !== undefined && !options.groupNames && !options.tokenize) {
    throw new Error("groupNames applies to tokenize: true only");
  }
}

/** Entry count at which a one-time warning is emitted. */
const MAPPING_WARN_THRESHOLD = 100_000;

/**
 * Maps real PII values to consistent labels within a session.
 *
 * The mapping is keyed on the **raw PII value** and is never evicted — evicting
 * would hand a previously seen value a second label and quietly break
 * referential integrity. Two consequences worth designing around:
 *
 * - It grows for as long as the process runs. Call `clear()` between workloads;
 *   a warning is emitted once the mapping passes `MAPPING_WARN_THRESHOLD`.
 * - Labels are shared by every caller of the same instance, including every
 *   caller of the module-level `redact()`. A label repeated across two
 *   documents reveals that they contain the same underlying value, so give each
 *   tenant its own `EuRedact` instance rather than sharing the module-level one.
 */
class ReferentialMapper {
  private counters = new Map<EntityType | string, number>();
  private mapping = new Map<string, string>();
  private warned = false;

  getLabel(text: string, entityType: EntityType | string): string {
    if (!this.mapping.has(text)) {
      const count = (this.counters.get(entityType) ?? 0) + 1;
      this.counters.set(entityType, count);
      this.mapping.set(text, `${entityType}_${count}`);
      if (!this.warned && this.mapping.size > MAPPING_WARN_THRESHOLD) {
        this.warned = true;
        // eslint-disable-next-line no-console -- n8n's linter (rules-engine#286): the SDK's documented warning; the n8n node's build drops console calls
        console.warn(
          `[euredact] Referential integrity mapping holds ${this.mapping.size} ` +
          `raw PII values and is never evicted. Call clear() between workloads ` +
          `to release them.`,
        );
      }
    }
    return this.mapping.get(text)!;
  }

  clear(): void {
    this.counters.clear();
    this.mapping.clear();
    this.warned = false;
  }
}

/** Options for {@link EuRedact.addCustomPattern} (rules-engine#216). */
/**
 * What cloud mode needs from a client: `CloudClient` is one. Pass your own to
 * `new EuRedact({ cloudClient })` to use a configuration of its own instead of
 * the one `configure()` set, or a transport of your own, such as an n8n node's
 * request helpers (rules-engine#242). `redact` resolves to the service's answer
 * parsed by `toResult`; `groupPeople` numbers a split document's people.
 */
export interface CloudTransport {
  /** `countries` is set only for a document that spans several (rules-engine#209);
   *  neither, for a document without a country, which the service infers (rules-engine#279). */
  redact(text: string, options: { country?: string; countries?: string[]; countriesInferred?: boolean; idempotencyKey?: string }): Promise<RedactResult>;
  /** With `parts` and `groups`, one row per (part, name), and `bases` with
   *  them: see `CloudClient.groupPeople`. */
  groupPeople(
    names: string[],
    options?: { parts: number[]; groups: Array<number | null>; bases?: Array<string | null> },
  ): Promise<{ entity: number[]; people: Person[] }>;
}

export interface CustomPatternOptions {
  /** A built-in validator's name ("luhn", "iban", ...) or a function of the
   *  matched text; a match it rejects is no candidate. */
  validator?: string | CustomValidator | null;
  /** Words one of which must be near a match, within 150 characters or in its
   *  column header, compared case-insensitively (rules-engine#219). */
  context?: string[] | null;
}

export interface RedactOptions {
  /**
   * Scope. Detections attributed elsewhere are flagged `outOfScope`, never
   * dropped, and this also acts as a prior when resolving which national
   * scheme owns an ambiguous value. It does **not** gate what is looked for.
   */
  countries?: string[] | null;
  /**
   * A prior only. Helps resolve ambiguity without narrowing scope or flagging
   * anything out of scope.
   */
  countryHint?: string[] | null;
  /**
   * Shares country evidence across the chunks of one document, so a chunk
   * carrying no country signal of its own is still scored against what the
   * rest of the document showed. Pass the same object for every chunk, with
   * `chunkOffset` set to where the chunk starts in the whole document.
   */
  context?: DocumentContext | null;
  /** Offset of this chunk within the document. Used only to rebase spans
   *  recorded in `context`; returned detections are relative to `text`. */
  chunkOffset?: number;
  mode?: string;
  referentialIntegrity?: boolean;
  /**
   * Replace each value with a reversible token (`EMAIL_K7Q2`) and return the
   * token -> value mapping in `RedactResult.tokens`; see `restore()`. Tokens
   * are unique to the call. Cannot be combined with `referentialIntegrity`.
   */
  tokenize?: boolean;
  /**
   * With `tokenize`, derive each token from this secret (a string or bytes, at
   * least 16 bytes) instead of drawing it: the same key, type and value give
   * the same token in every call and in both SDKs, `TYPE_` plus 12 characters
   * (rules-engine#210). Keep it secret: with the key, a dictionary of
   * candidate values can be tested against the tokens. Never stored on the
   * result.
   */
  tokenKey?: string | Uint8Array;
  /**
   * With `tokenize`, one person's names share one token id, a letter per form
   * (`PERSON_NAME_K7Q2a`, `PERSON_NAME_K7Q2b`), when the cloud service numbers
   * them (`Detection.entity`). `false` gives every exact text its own token,
   * as before 1.2.0: for legal or audit work, where two people under one id is
   * unacceptable and a few unjoined variants are fine, or for a downstream
   * that expects one token per exact form. Default `true` (rules-engine#233).
   */
  groupNames?: boolean;
  /**
   * Values never to redact, matched whole and case-insensitively against each
   * detection. Merged with the instance's allowlist.
   */
  allowlist?: string[] | null;
  /**
   * Domains whose addresses are never redacted, e.g. `["acme.be"]`. Applies to
   * EMAIL and URL only, and covers subdomains. Merged with the instance list.
   */
  allowlistDomains?: string[] | null;
  /**
   * Regular expressions (JavaScript syntax, `u` flag); a detection whose whole
   * text, as written in the document, matches one is left in the text and
   * reported in `RedactResult.exempted` (`ruleKind: "pattern"`). Screened for
   * catastrophic backtracking like a custom pattern. Merged with the instance
   * list (rules-engine#221).
   */
  allowPatterns?: string[] | null;
  /**
   * Entity types to leave in the text: neither in `detections` nor masked, and
   * each such detection reported in `RedactResult.exempted` (`ruleKind:
   * "type"`). Names are case-insensitive and legacy names resolve; unknown
   * names throw. Merged with the instance's list. Default: nothing excluded.
   * In `mode: "cloud"` an excluded rules type is still masked in the text sent
   * to the service — this decides what comes back, not what may leave.
   */
  excludeTypes?: string[] | null;
  /**
   * What replaces a detected value: `"label"` (the default, `[EMAIL]`),
   * `"mask"` (an identifier, such as a card, account, phone or ID number, in its
   * own format with every letter and digit replaced by `maskChar`:
   * `**** **** ****`; any other value as `*****`, or `*****@***.**` for an
   * e-mail address, whatever its length) or `"partial"` (as `"mask"`, showing
   * the last four letters or digits of an identifier that has at least eight:
   * `**** **** **** 7034`). Not reversible; cannot be combined with `tokenize`
   * or `referentialIntegrity` (rules-engine#218, #293).
   */
  maskStyle?: "label" | "mask" | "partial" | null;
  /** The character `"mask"` and `"partial"` write; default `"*"`. */
  maskChar?: string | null;
  /**
   * A function of the `Detection` returning the text to write in its place;
   * overrides `maskStyle`. Disables the result cache, since the function may
   * not be deterministic.
   */
  replacement?: ((detection: Detection) => string) | null;
  detectDates?: boolean;
  cache?: boolean;
  /**
   * `mode: "cloud"` only. Sent as the request's `Idempotency-Key`: the same key
   * returns the same job instead of running (and billing) the document again,
   * which is what a caller retrying after its own timeout needs. One is
   * generated per call when omitted.
   */
  idempotencyKey?: string;
  /**
   * `mode: "cloud"` only. A document over the service's input cap is split,
   * sent in parts and merged into one result (`"auto"`, the default;
   * `cloud.chunks` lists the parts). `"off"` sends it whole, so an oversized
   * one throws `TooLargeError`. A {@link ChunkingOptions} sets the part size,
   * overlap, splitter, concurrency and limits (rules-engine#183).
   */
  chunking?: "auto" | "off" | ChunkingOptions;
}

const DEFAULT_MAX_INPUT_LENGTH = 10_485_760;  // ~10 MB of text

/**
 * Reject a bare string where a list of country codes is expected.
 *
 * `countries: "NL"` is iterable, so it walks into the codes "N" and "L".
 * Neither resolves, so nothing is declared — and every detection that *does*
 * carry a country is then flagged `outOfScope`. A caller following the
 * documented pattern of filtering on that field silently keeps none of them,
 * while `redactedText` still looks perfectly correct. The failure direction is
 * "no PII here", from a one-character typo.
 *
 * This already threw in Node, but by accident and only once something happened
 * to call `.map` on it — deep in the call, with a message naming neither the
 * argument nor the fix.
 *
 * A wrong *code* is data and only warns; raising there would invite callers to
 * wrap redaction in try/catch and skip it. A wrong *type* is a programming
 * error with no correct interpretation to fall back on.
 */
function checkCountryArg(value: unknown, param: string): void {
  if (typeof value === "string") {
    throw new TypeError(
      `${param} must be an array of country codes, not a bare string. ` +
      `Pass ${param}: ["${value}"] rather than ${param}: "${value}" — a string ` +
      `is iterated character by character, which silently declares nothing and ` +
      `flags every detection outOfScope.`
    );
  }
}

export class EuRedact {
  private engine = new RuleEngine();
  private cache = new ResultCache();
  private referentialMapper = new ReferentialMapper();
  private maxInputLength: number;
  private allowlist: Map<string, string>;
  private allowlistDomains: Map<string, string>;
  private allowPatterns: AllowPattern[];
  private customNames = new Set<string>();
  private excludeTypes: Set<string>;
  private masking: Pick<RedactOptions, "maskStyle" | "maskChar" | "replacement">;
  private cloudClient: CloudTransport | null;

  /**
   * @param options.maxInputLength Longest document `redact` accepts, in characters.
   * @param options.allowlist Values never to redact, for every call on this
   *   instance — an organisation's own name, its own addresses. Merged with
   *   the per-call `allowlist`. Matched whole, case-insensitively.
   * @param options.excludeTypes Entity types never reported or masked, for
   *   every call on this instance, e.g. `["JOB_TITLE", "FINANCIAL_AMOUNT"]`.
   *   Merged with the per-call value. Unknown names throw.
   * @param options.maskStyle, options.maskChar, options.replacement The default
   *   replacement for every call on this instance; see `RedactOptions`. A
   *   per-call value overrides each (rules-engine#218).
   * @param options.cloudClient The client cloud mode sends through, for every
   *   call on this instance. Default: a `CloudClient` built from `configure()`.
   *   Pass `new CloudClient(config)` to give an instance its own key and
   *   endpoint, so one process can serve several accounts, or any
   *   `CloudTransport` (rules-engine#242).
   */
  constructor(options?: {
    maxInputLength?: number;
    allowlist?: string[] | null;
    allowlistDomains?: string[] | null;
    allowPatterns?: string[] | null;
    excludeTypes?: string[] | null;
    maskStyle?: RedactOptions["maskStyle"];
    maskChar?: string | null;
    replacement?: RedactOptions["replacement"];
    cloudClient?: CloudTransport | null;
  }) {
    this.maxInputLength = options?.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
    this.allowlist = normalizeAllowlist(options?.allowlist);
    this.allowlistDomains = normalizeDomains(options?.allowlistDomains);
    this.allowPatterns = compileAllowPatterns(options?.allowPatterns);
    this.excludeTypes = normalizeExcludeTypes(options?.excludeTypes);
    checkMasking(options ?? {});
    this.masking = { maskStyle: options?.maskStyle, maskChar: options?.maskChar, replacement: options?.replacement };
    this.cloudClient = options?.cloudClient ?? null;
  }

  /**
   * Register a custom regex pattern detected as `name`. `options.validator`,
   * optional, filters its matches inside the engine: a built-in validator's
   * name ("luhn", "iban", ...) or a function that takes the matched text and
   * returns whether it is one. A rejected match leaves its span to the
   * built-in patterns; an accepted one ranks as validated. A function that
   * throws keeps the match, and warns once. `options.context` gates the
   * pattern on a nearby label: one of the words within 150 characters of a
   * match, or in its column header.
   */
  addCustomPattern(name: string, pattern: string, options?: CustomPatternOptions): void {
    this.engine.addCustomPattern(name, pattern, options?.validator ?? null, options?.context ?? null);
    this.customNames.add(name);
    this.cache.clear();
  }

  /**
   * Remove every custom pattern registered as `name`. Returns whether anything
   * was removed; the result cache is cleared when something was
   * (rules-engine#223).
   */
  removeCustomPattern(name: string): boolean {
    const removed = this.engine.removeCustomPattern(name);
    if (removed) {
      this.customNames.delete(name);
      this.cache.clear();
    }
    return removed;
  }

  /** The custom patterns registered on this instance, in the order added. */
  customPatterns(): CustomPattern[] {
    return this.engine.customPatterns().map((p) => ({
      name: String(p.entityType), pattern: p.pattern, validator: p.validator,
      context: p.requiresContext ? [...p.contextKeywords] : null,
    }));
  }

  /** Clear the result cache and referential integrity mappings.
   *  Call this in long-running processes to free PII from memory. */
  clear(): void {
    this.cache.clear();
    this.referentialMapper.clear();
  }

  /** The instance allowlist merged with a call's, in comparison form. */
  private allowedFor(options: RedactOptions): Map<string, string> {
    const allowed = new Map(this.allowlist);
    for (const [k, v] of normalizeAllowlist(options.allowlist)) allowed.set(k, v);
    return allowed;
  }

  /** The instance's excluded types merged with a call's. */
  private excludedFor(options: RedactOptions): Set<string> {
    const excluded = new Set(this.excludeTypes);
    for (const t of normalizeExcludeTypes(options.excludeTypes, this.customNames)) excluded.add(t);
    return excluded;
  }

  /** The instance allow patterns merged with a call's, each once. */
  private patternsFor(options: RedactOptions): AllowPattern[] {
    const seen = new Set(this.allowPatterns.map(([p]) => p));
    return [...this.allowPatterns, ...compileAllowPatterns(options.allowPatterns).filter(([p]) => !seen.has(p))];
  }

  /** The instance domain list merged with a call's. */
  private domainsFor(options: RedactOptions): Map<string, string> {
    const domains = new Map(this.allowlistDomains);
    for (const [k, v] of normalizeDomains(options.allowlistDomains)) domains.set(k, v);
    return domains;
  }

  /**
   * The label function a call's masking options ask for, with the cache key it
   * contributes (null: do not cache), or null for the default labels.
   */
  private maskingFor(options: RedactOptions): { labelFor: LabelFor; key: string | null } | null {
    // A call's maskChar needs a style to apply to: its own, or the instance's.
    checkMasking({ ...options, maskStyle: options.maskStyle ?? this.masking.maskStyle });
    const style = options.maskStyle ?? this.masking.maskStyle ?? null;
    const char = options.maskChar ?? this.masking.maskChar ?? null;
    const replacement = options.replacement ?? this.masking.replacement ?? null;
    let masking: { labelFor: LabelFor; key: string | null } | null;
    if (replacement !== null) {
      masking = {
        labelFor: (det) => {
          const out: unknown = replacement(det);
          if (typeof out !== "string") throw new TypeError(`replacement returned ${typeof out}, not string`);
          return out;
        },
        key: null,
      };
    } else if (style === null || style === "label") {
      masking = null;
    } else {
      const c = char ?? "*";
      const visible = style === "partial" ? PARTIAL_VISIBLE : 0;
      masking = {
        labelFor: (det, value) => {
          const kind = String(det.entityType);
          if (!IDENTIFIER_TYPES.has(kind)) return maskedWhole(kind, c);
          return maskedValue(value, c, countAlnum(value) >= PARTIAL_MINIMUM ? visible : 0);
        },
        key: `${style}:${c}`,
      };
    }
    if (masking !== null && (options.tokenize || options.referentialIntegrity)) {
      throw new Error("maskStyle and replacement choose the replacement themselves; "
        + "they cannot be combined with tokenize or referentialIntegrity");
    }
    return masking;
  }

  /** The label function for one call, given its output options. */
  private labelFor(referentialIntegrity: boolean, tokenMapper: TokenMapper | null): LabelFor {
    if (tokenMapper !== null) return tokenMapper.getToken;
    if (referentialIntegrity) {
      const mapper = this.referentialMapper;
      // Keyed on the value as the patterns read it (NFC, ASCII digits): one
      // value spelt two ways is one value (rules-engine#159).
      return (det) => mapper.getLabel(normalize(det.text)[0], det.entityType);
    }
    return (det) => `[${det.entityType}]`;
  }

  /**
   * Run the rules here, then send what they left to the cloud tier.
   *
   * Local-first: the rules engine masks everything it can find on the caller's
   * machine, and only that masked text is sent. The service looks for what has
   * no shape to match on — names, employers, diagnoses — and answers with
   * spans relative to the text it received, which are mapped back onto the
   * original here.
   *
   * This is minimisation, not an exemption: what the rules miss, and the names
   * and diagnoses the model is there to find, still travel.
   *
   * Options the service cannot honour throw rather than being ignored. Silently
   * dropping one would mean returning a result that does not match what was
   * asked for — which, for anything that changes which spans come back, is
   * under-redaction wearing a plausible face.
   */
  private async redactViaCloud(text: string, options: RedactOptions): Promise<RedactResult> {
    const masking = this.maskingFor(options);
    const { CloudError, TooLargeError } = await import("./cloud/errors.js");
    const { resolveChunking, runChunked } = await import("./cloud/chunking.js");
    const countries = options.countries && options.countries.length > 0 ? options.countries : null;

    // One country or several: the local pass runs all of them, and the
    // gateway's rules pass too. The model never sees a country (rules-engine#209).
    // None: the local pass runs every country's patterns, as local mode does,
    // and the request carries no country for the service to infer them
    // (rules-engine#279, euredact-inference#469).
    if (countries && new Set(countries.map(c => c.trim().toUpperCase())).size > 16) {
      throw new Error("cloud mode takes at most 16 countries");
    }
    if (options.countryHint) {
      throw new Error("countryHint is not supported in cloud mode");
    }
    if (options.context || options.chunkOffset) {
      throw new Error(
        "context/chunkOffset are not supported in cloud mode: pass the whole " +
        "document, and cloud mode splits it itself when it is over the input cap " +
        "(see chunking)",
      );
    }
    if (options.referentialIntegrity) {
      throw new Error("referentialIntegrity is not supported in cloud mode");
    }
    const split = resolveChunking(options.chunking ?? "auto");

    const allowed = this.allowedFor(options);
    const domains = this.domainsFor(options);
    const excluded = this.excludedFor(options);
    const client = this.cloudClient ?? new (await import("./cloud/client.js")).CloudClient();

    // Dates are always on, whatever detectDates says: that is the rules output
    // the model was trained against, and a date of birth the rules can place
    // has no reason to travel. It is the one ignored option that is safe to
    // ignore — it can only cause MORE to be detected, never less.
    //
    // No allowlist, no excluded types and no tokens on this pass. An exemption
    // says what the caller wants back, not what may leave: an excluded EMAIL is
    // still masked in the request. All three are applied below, after the
    // response, to the merged spans.
    const local = this.redactRules(
      text, { countries, detectDates: true, cache: options.cache }, new Map(), new Map(),
    );
    const [masked, labels] = maskForCloud(text, local.detections);
    // The client converts the service's code-point offsets to UTF-16 units of
    // the text it sent, so everything from here on is in one unit.
    // The caller's countries; without any, the ones the local pass inferred
    // from the original text, strongest first: the masked text leaves the
    // service little to infer from. None inferred: no country, and the
    // service infers its own (rules-engine#279).
    const codes = countries
      ? [...new Set(countries.map(c => c.trim().toUpperCase()))]
      : local.inferredCountries.map(([code]) => code).slice(0, 16);
    // `countries` only for several, so a transport written for one keeps
    // working; neither without one.
    const where = {
      ...(codes.length === 0 ? {} : codes.length === 1 ? { country: codes[0] } : { country: codes[0], countries: codes }),
      // Inferred countries are flagged so; a transport that does not read the
      // option ignores it (rules-engine#279).
      ...(codes.length > 0 && !countries ? { countriesInferred: true } : {}),
    };
    const grouping = Boolean(options.tokenize) && (options.groupNames ?? true);
    const remote = split === null
      ? await client.redact(masked, { ...where, idempotencyKey: options.idempotencyKey })
      // Over the input cap, the document is sent in parts and the answers
      // merged, all in the masked text (rules-engine#183).
      : await runChunked(
        (part, key) => client.redact(part, { ...where, idempotencyKey: key }),
        masked, labels.map(l => [l[0], l[1]] as [number, number]), split, options.idempotencyKey,
        (s, e) => spanOntoOriginal(s, e, masked, text, labels, CloudError),
        TooLargeError,
        // Each part numbers its own people; they are numbered over the
        // document only for the tokens (rules-engine#247).
        grouping ? body => numberPeopleOverParts(body, client, CloudError) : undefined,
      );

    // A new array throughout: `local` may be the cached rules result.
    const [remoteDetections, cut] = cutAllowlisted(
      text, ontoOriginal(remote.detections, masked, text, labels, CloudError), allowed);
    const [detections, byRule] = exempt(text, [...local.detections, ...remoteDetections], allowed, domains, excluded,
                                        this.patternsFor(options));
    const exempted = cut.length === 0 ? byRule
      : [...cut, ...byRule].sort((a, b) => a.start - b.start || b.end - a.end);
    detections.sort((a, b) => a.start - b.start || b.end - a.end);
    const people = !grouping
      // The person numbers serve the tokens only; nothing else reads them, so
      // they are not reported (rules-engine#233).
      ? detections.map((d) => {
        if (d.entity === undefined) return d;
        const rest: Detection = { ...d };
        delete rest.entity;
        return rest;
      })
      : detections;
    const tokenMapper = options.tokenize
      ? new TokenMapper(
        text,
        people,
        options.tokenKey === undefined ? null : tokenKeyBytes(options.tokenKey),
        options.groupNames ?? true,
      )
      : null;
    // The service's name for each person the tokens label, with the person's
    // token, so a result restores on its own (rules-engine#248).
    const named: Person[] = [];
    if (tokenMapper && grouping) {
      for (const person of remote.people ?? []) {
        const token = tokenMapper.personToken(person.entity);
        if (token !== undefined) named.push({ ...person, token });
      }
    }
    return {
      ...local,
      // Nothing inferred from the original text and so no country sent: the
      // service's inference is the only one there is (rules-engine#295).
      ...(codes.length === 0 && remote.inferredCountries.length > 0 ? { inferredCountries: remote.inferredCountries } : {}),
      redactedText: applyReplacements(text, people, masking?.labelFor ?? this.labelFor(false, tokenMapper)),
      detections: people,
      source: "cloud",
      tokens: tokenMapper ? tokenMapper.tokens : {},
      exempted,
      ...(remote.cloud ? { cloud: remote.cloud } : {}),
      review: withRedactedFlags(reviewOntoOriginal(remote.review, masked, text, labels, CloudError,
        spans => exempt(text, cutAllowlisted(text, spans, allowed)[0], allowed, domains, excluded,
          this.patternsFor(options))[0]), people),
      ...(grouping && options.tokenize ? { people: named } : {}),
    };
  }

  redact(text: string, options: RedactOptions = {}): RedactResult {
    checkCountryArg(options.countries, "countries");
    checkCountryArg(options.countryHint, "countryHint");
    checkLabelOptions(options);
    const allowed = this.allowedFor(options);
    const domains = this.domainsFor(options);
    const excluded = this.excludedFor(options);

    const requestedMode = options.mode ?? "rules";
    if (requestedMode === "cloud") {
      // Cannot be served synchronously: the cloud tier is a network call, and
      // returning rules-only output instead would be the silent under-redaction
      // this guard exists to prevent. Point at the async entry point rather
      // than inventing a Promise-or-value union return type.
      throw new Error(
        'mode: "cloud" is asynchronous — use redactAsync(text, { mode: "cloud" }) ' +
        "(or EuRedact#redactAsync). redact() is synchronous and can only serve " +
        'mode: "rules".',
      );
    }
    if (requestedMode !== "rules") {
      throw new Error(
        `unknown mode ${JSON.stringify(requestedMode)}: expected "rules" or "cloud"`,
      );
    }
    if (options.idempotencyKey !== undefined) {
      throw new Error(
        'idempotencyKey applies to mode: "cloud" only: a rules-only redaction makes no request to deduplicate',
      );
    }
    if (options.chunking !== undefined && options.chunking !== "auto") {
      throw new Error('chunking applies to mode: "cloud" only: a rules-only redaction sends nothing to split');
    }

    return this.redactRules(text, options, allowed, domains, excluded);
  }

  /** The local pipeline: normalise, detect, exempt, mask. */
  private redactRules(
    text: string,
    options: RedactOptions,
    allowed: Map<string, string>,
    domains: Map<string, string>,
    excluded: ReadonlySet<string> = new Set(),
  ): RedactResult {
    if (text.length > this.maxInputLength) {
      throw new Error(
        `Input text length (${text.length.toLocaleString()} chars) exceeds the maximum ` +
        `(${this.maxInputLength.toLocaleString()} chars). Split the input or ` +
        `increase maxInputLength when constructing EuRedact.`
      );
    }

    const {
      countries = null,
      countryHint = null,
      context = null,
      chunkOffset = 0,
      referentialIntegrity = false,
      tokenize = false,
      detectDates = false,
    } = options;
    // A context makes the result depend on evidence from other chunks, so the
    // text no longer identifies the result. Caching is disabled rather than
    // keyed on the context, whose contents change as chunks arrive.
    //
    // Tokens are minted per call and the mapping is the caller's only copy. A
    // cached tokenized result gave a second call on the same text the same
    // tokens, linking the two, and kept the mapping on the instance
    // (rules-engine#177). Neither looked up nor stored.
    const masking = this.maskingFor(options);
    // A caller's replacement function may not be deterministic, so its output
    // is never reused; a mask style is keyed like any other output option.
    const cache = context !== null || tokenize || (masking !== null && masking.key === null)
      ? false : (options.cache ?? true);

    const [normalizedText, offsetMapping] = normalize(text);

    const countriesTuple = countries
      ? countries.map(c => c.toUpperCase()).sort()
      : ["ALL"];
    // countryHint changes attribution, so it must key the cache too.
    const hintKey = countryHint ? countryHint.map(c => c.toUpperCase()).sort().join(",") : "";
    // referentialIntegrity changes the labels, not the spans, so a cached
    // bracketed result is the wrong answer for a labelled call on the same
    // text — it has to key the cache too.
    // JSON rather than a joined string: an entry may itself contain the
    // separator, and two different lists must never share a key.
    const patterns = this.patternsFor(options);
    const allowKey = (allowed.size ? JSON.stringify([...allowed.keys()].sort()) : "")
      + (domains.size ? "|dom=" + JSON.stringify([...domains.keys()].sort()) : "")
      + (excluded.size ? "|excl=" + JSON.stringify([...excluded].sort()) : "")
      + (patterns.length ? "|pat=" + JSON.stringify(patterns.map(([p]) => p)) : "")
      + (masking?.key ? "|mask=" + masking.key : "");
    // The BIC registry decides which BICs are valid, so a new one must not be
    // answered from results computed under the old (rules-engine#150).
    const cacheMode = `rules|dates=${detectDates}|hint=${hintKey}|ri=${referentialIntegrity}`
      + `|tok=${tokenize}|allow=${allowKey}|bic=${registryGeneration()}`;

    let cacheKey: string | undefined;
    if (cache) {
      // The text as given, not as normalised: the result is built from it, so
      // an NFD and an NFC spelling are two entries (rules-engine#150).
      cacheKey = this.cache.key(text, countriesTuple, cacheMode);
      const cached = this.cache.get(cacheKey);
      if (cached !== null) return cached;
    }

    const {
      detections: rawDetections,
      evidence,
      scores,
    } = this.engine.detectWithEvidence(
      normalizedText, countries, countryHint,
      context !== null ? context.evidence : null,
    );
    if (context !== null) context.add(evidence, chunkOffset);
    let detections = rawDetections;

    // Map offsets back to the original text, and report what it says there: a
    // detection's text is the document's, full-width digits and NFD included,
    // not the normalised form the patterns read (rules-engine#150).
    if (normalizedText !== text) {
      if (offsetMapping !== null) {
        detections = detections.map(d => ({
          ...d,
          start: mapOffsetToOriginal(d.start, offsetMapping),
          end: mapOffsetToOriginal(d.end, offsetMapping),
        }));
      }
      detections = detections.map(d => ({ ...d, text: text.slice(d.start, d.end) }));
    }

    if (!detectDates) {
      detections = detections.filter(d => !DATE_TYPES.has(d.entityType));
    }
    const [kept, exempted] = exempt(text, detections, allowed, domains, excluded, patterns);
    detections = kept;

    detections.sort((a, b) => a.start - b.start || b.end - a.end);

    const tokenMapper = tokenize
      ? new TokenMapper(
        text,
        detections,
        options.tokenKey === undefined ? null : tokenKeyBytes(options.tokenKey),
        options.groupNames ?? true,
      )
      : null;
    const redacted = applyReplacements(text, detections, masking?.labelFor ?? this.labelFor(referentialIntegrity, tokenMapper));

    // Report the inference so it can be audited. Spans in `evidence` are
    // offsets into the normalised text that was scanned; unlike `detections`,
    // they are not mapped back to the text as given.
    const inferredCountries = [...weightsToRanking(scores).entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

    const result: RedactResult = {
      redactedText: redacted,
      detections,
      source: "rules",
      degraded: false,
      inferredCountries,
      evidence,
      detectionMode: countries && countries.length ? "declared" : "inferred",
      tokens: tokenMapper ? tokenMapper.tokens : {},
      exempted,
    };

    if (cache && cacheKey) {
      this.cache.put(cacheKey, result);
    }

    return result;
  }

  /**
   * Redact, awaiting the cloud tier when `mode: "cloud"` is asked for.
   *
   * `mode: "rules"` resolves immediately with exactly what `redact()` returns,
   * so callers that may or may not use the cloud tier can hold one code path.
   */
  async redactAsync(text: string, options: RedactOptions = {}): Promise<RedactResult> {
    const mode = options.mode ?? "rules";
    if (mode !== "cloud") return this.redact(text, options);
    checkLabelOptions(options);
    return this.redactViaCloud(text, options);
  }

  redactBatch(texts: string[], options: RedactOptions = {}): RedactResult[] {
    // Generation is country-blind, so every country's patterns are loaded
    // regardless of what the caller declared.
    this.engine.loadCountries(null);
    return texts.map(text => this.redact(text, options));
  }
}
