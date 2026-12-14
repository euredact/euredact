/**
 * [CLOUD EXTENSION] The service's wire format: its JSON answer to a redaction
 * as a `RedactResult`, its error bodies as typed errors.
 *
 * Kept apart from the fetch-based `CloudClient` so that a caller with its own
 * transport, the n8n node's request helpers for one, can parse answers without
 * this module touching the network or any global (rules-engine#242).
 */

import {
  CloudError,
  InferenceFailedError,
  NotFoundError,
  InsufficientCreditsError,
  QuotaExceededError,
  RateLimitedError,
  ResultExpiredError,
  TooLargeError,
} from "./errors.js";
import {
  canonicalType,
  DetectionSource,
  EntityType,
  type CloudInfo,
  type Detection,
  type Person,
  type RedactResult,
  type Review,
  type Unlocated,
  type Usage,
  type UsageFactor,
} from "../types.js";

/** One span as the service reports it. */
export interface WireSpan {
  start: number;
  end: number;
  text: string;
  type: string;
  source: string;
  match?: string;
  confidence?: string;
  score?: unknown;
  /** The person a PERSON_NAME span belongs to, per job (rules-engine#233). */
  entity?: unknown;
}

export interface WireResult {
  job_id?: string;
  status?: string;
  redacted_text?: string;
  entities?: WireSpan[];
  unlocated?: unknown;
  model_version?: string | null;
  stats?: Record<string, unknown>;
  usage?: unknown;
  review?: unknown;
  error?: string;
  detail?: Record<string, unknown>;
  location?: string;
}

/**
 * Canon name -> EntityType, tolerating one this build has not heard of.
 *
 * An unknown type is passed through as a plain string rather than dropped:
 * `Detection.entityType` is `EntityType | string` precisely so a client one
 * release behind the service does not silently lose a whole category of PII.
 */
function toEntityType(raw: string): EntityType | string {
  const canonical = canonicalType(raw);
  const known = (Object.values(EntityType) as string[]).includes(canonical);
  return known ? (canonical as EntityType) : canonical;
}

/**
 * Map the service's offsets, which count code points, onto this SDK's, which
 * count UTF-16 units.
 *
 * The two agree until the first character outside the BMP — an emoji, say —
 * after which every service offset is short by one unit per such character.
 * Returns the identity when the text has none, which is the common case and
 * costs one regex test.
 */
/** @internal Shared with cloud/batches.ts. */
export function codePointOffsets(text: string): (cp: number) => number {
  if (!/[\uD800-\uDBFF]/.test(text)) return cp => cp;
  const units: number[] = [];
  let i = 0;
  for (const ch of text) {
    units.push(i);
    i += ch.length;
  }
  units.push(i);
  return cp => units[Math.min(cp, units.length - 1)];
}

/** @internal */
export function isInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

/**
 * The `usage` block, or undefined when absent or malformed. Shared rules with
 * the Python SDK (`conformance/cloud_usage.json`): `tokens` and `credits` are
 * integers, `billing_rate` a number, `factors` a list whose entries carry a
 * string `code`. Anything else there drops the whole block rather than
 * reporting a cost nobody can trust; unknown keys are ignored.
 * @internal Exported for the conformance test.
 */
export function toUsage(raw: unknown): Usage | undefined {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const u = raw as Record<string, unknown>;
  if (!isInteger(u.tokens) || !isInteger(u.credits) || typeof u.billing_rate !== "number"
      || !Array.isArray(u.factors)) return undefined;
  const factors: UsageFactor[] = [];
  for (const f of u.factors as unknown[]) {
    if (f === null || typeof f !== "object" || Array.isArray(f)) return undefined;
    const r = f as Record<string, unknown>;
    if (typeof r.code !== "string") return undefined;
    const factor: UsageFactor = { code: r.code, detail: typeof r.detail === "string" ? r.detail : "" };
    if (Array.isArray(r.types)) factor.types = r.types.filter((t): t is string => typeof t === "string");
    factors.push(factor);
  }
  return { tokens: u.tokens, billingRate: u.billing_rate, credits: u.credits, factors };
}

function str(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/**
 * The service's account of a request beside its spans. Shared rules with the
 * Python SDK (`conformance/cloud_result.json`): a field of the wrong type reads
 * as absent, and an unlocated entry without string `text` is skipped.
 * @internal
 */
export function toCloudInfo(payload: Record<string, unknown>): CloudInfo {
  const unlocated: Unlocated[] = [];
  for (const item of Array.isArray(payload.unlocated) ? payload.unlocated : []) {
    if (item && typeof item === "object" && typeof (item as { text?: unknown }).text === "string") {
      const t = (item as { type?: unknown }).type;
      unlocated.push({
        text: (item as { text: string }).text,
        entityType: toEntityType(typeof t === "string" ? t : "OTHER"),
      });
    }
  }
  const usage = toUsage(payload.usage);
  return {
    jobId: str(payload.job_id),
    modelVersion: str(payload.model_version),
    ...(usage ? { usage } : {}),
    unlocated,
  };
}

/**
 * A 429 from the gateway's daily quota rather than the edge's rate limit: the
 * gateway answers in JSON with `detail.used` and `detail.limit`; nginx in HTML.
 * @internal
 */
export function isQuota(payload: Record<string, unknown>): boolean {
  const detail = payload.detail;
  return !!detail && typeof detail === "object" && "limit" in detail && "used" in detail;
}

/** The error for a non-success answer. @internal Shared with batches and account. */
/**
 * The gateway's answer for a job that ran and failed (rules-engine#184): 502
 * with `{"error": "inference failed"}`. The edge's 502 is HTML.
 * @internal Shared with cloud/account.ts.
 */
export function jobFailed(status: number, payload: Record<string, unknown>): boolean {
  return status === 502 && payload.error === "inference failed";
}

/** "inference failed for job <id>: <reason>", with what the service gave. */
function failureMessage(jobId: unknown, reason: unknown): string {
  let message = "inference failed";
  if (typeof jobId === "string" && jobId) message += ` for job ${jobId}`;
  if (typeof reason === "string" && reason) message += `: ${reason}`;
  return message;
}

/** @internal */
export function failedJobError(payload: Record<string, unknown>, jobId?: string | null): InferenceFailedError {
  const detail = (payload.detail && typeof payload.detail === "object" && !Array.isArray(payload.detail)
    ? payload.detail : {}) as Record<string, unknown>;
  const id = (typeof detail.job_id === "string" && detail.job_id) || jobId || null;
  return new InferenceFailedError(failureMessage(id, detail.reason), 502, detail, id);
}

export function cloudErrorFor(status: number, payload: Record<string, unknown>): CloudError {
  const message = typeof payload.error === "string" ? payload.error : `HTTP ${status}`;
  // A detail that is a sentence ("Budget spent") is kept under a key, as in
  // Python (rules-engine#159).
  const detail = (typeof payload.detail === "string" ? { message: payload.detail }
    : payload.detail && typeof payload.detail === "object"
    ? payload.detail : {}) as Record<string, unknown>;
  if (jobFailed(status, payload)) return failedJobError(payload);
  if (status === 401) return new CloudError(`authentication failed: ${message}`, status);
  if (status === 402) return new InsufficientCreditsError(message, status, detail);
  if (status === 404) return new NotFoundError(message, status, detail);
  if (status === 410) return new ResultExpiredError(message, status, detail);
  if (status === 413) return new TooLargeError(message, status, detail);
  if (status === 429) {
    return isQuota(payload)
      ? new QuotaExceededError(message, status, detail)
      : new RateLimitedError("rate limited by the service (HTTP 429); try again shortly", status, detail);
  }
  return new CloudError(message, status, detail);
}

/** @internal Shared with cloud/batches.ts. */
/** A score in [0, 1], or null for anything else. @internal */
/** The person a span belongs to (rules-engine#233), or null for anything that
 *  is not a whole number: an older gateway sends no key at all. */
export function toEntityId(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) ? value : null;
}

export function toScore(value: unknown): number | null {
  return typeof value === "number" && value >= 0 && value <= 1 ? value : null;
}

/**
 * The service's review block (rules-engine#178), read as the Python SDK reads
 * it (`conformance/cloud_result.json`). A malformed field is absent, an
 * uncertain span that does not fit `text` is skipped: the review never fails a
 * redaction. Offsets arrive in code points, like the entities'.
 * @internal
 */
export function toReview(raw: unknown, text: string): Review | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const offset = codePointOffsets(text);
  const length = [...text].length;
  const uncertain: Detection[] = [];
  for (const item of Array.isArray(r.uncertain) ? r.uncertain : []) {
    if (!item || typeof item !== "object") continue;
    const { start, end, type, score } = item as Record<string, unknown>;
    if (!isInteger(start) || !isInteger(end) || !(0 <= start && start < end && end <= length)) continue;
    const s = offset(start), e = offset(end);
    uncertain.push({
      entityType: toEntityType(typeof type === "string" ? type : "OTHER"),
      start: s, end: e, text: text.slice(s, e),
      source: DetectionSource.CLOUD, country: null, confidence: "low", score: toScore(score),
    });
  }
  return {
    score: toScore(r.score),
    recommended: r.recommended === true,
    basis: str(r.basis),
    flags: Array.isArray(r.flags) ? r.flags.filter((f): f is string => typeof f === "string") : [],
    uncertain,
  };
}

/** A placed entity: an object with whole-number offsets, start <= end. */
function isSpan(span: unknown): boolean {
  if (span === null || typeof span !== "object") return false;
  const { start, end } = span as { start?: unknown; end?: unknown };
  return Number.isInteger(start) && Number.isInteger(end) && 0 <= (start as number) && (start as number) <= (end as number);
}

/**
 * The service's answer in the library's own types. An answer without a list
 * of placed entities throws: an empty object, a proxy's or captive portal's
 * HTML page answered with 200 (`readJson` makes it `{}`), a truncated body.
 * Read as "nothing found", it left every name the model is there to find in
 * clear (rules-engine#246).
 */
export function toResult(payload: WireResult, text: string): RedactResult {
  const offset = codePointOffsets(text);
  const entities: unknown = payload.entities;
  if (!Array.isArray(entities) || !entities.every(isSpan)) {
    throw new CloudError("malformed answer from the euRedact service: no list of placed entities, so what it found is unknown");
  }
  const detections: Detection[] = (entities as WireSpan[]).map(span => ({
    entityType: toEntityType(span.type),
    start: offset(span.start),
    end: offset(span.end),
    text: span.text,
    source: span.source === "model" ? DetectionSource.CLOUD : DetectionSource.RULES,
    country: null,
    // A model span carries no evidence of its own: the service's label when it
    // sends one, never an invented "high" (rules-engine#108); with a
    // calibrated model it sends one, and the score behind it (rules-engine#178).
    ...(span.source === "model"
      ? { confidence: typeof span.confidence === "string" && span.confidence ? span.confidence : null,
          score: toScore(span.score) }
      : { confidence: span.confidence ?? "high" }),
    ...(toEntityId(span.entity) !== null ? { entity: toEntityId(span.entity)! } : {}),
  }));
  detections.sort((a, b) => a.start - b.start || b.end - a.end);
  return {
    redactedText: payload.redacted_text ?? text,
    detections,
    source: "cloud",
    degraded: false,
    inferredCountries: toInferredCountries((payload as Record<string, unknown>).inferred_countries),
    evidence: [],
    detectionMode: "declared",
    tokens: {},
    exempted: [],
    cloud: toCloudInfo(payload as Record<string, unknown>),
    review: toReview(payload.review, text),
    people: toPeople((payload as Record<string, unknown>).people),
  };
}

/**
 * The service's name for each person it numbered (rules-engine#248). An entry
 * it cannot read is left out: that person is restored by the fullest form the
 * text writes instead.
 */
/**
 * The countries the service inferred for a request sent without one, strongest
 * first, as `[code, score]` pairs like the local engine's (rules-engine#279,
 * euredact-inference#469). Absent when the request named countries; a pair it
 * cannot read is left out.
 */
export function toInferredCountries(value: unknown): Array<[string, number]> {
  if (!Array.isArray(value)) return [];
  return value.flatMap((pair): Array<[string, number]> =>
    Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" && pair[0].trim() !== ""
      && typeof pair[1] === "number" && Number.isFinite(pair[1])
      ? [[pair[0].trim().toUpperCase(), pair[1]]] : []);
}

export function toPeople(value: unknown): Person[] {
  if (!Array.isArray(value)) return [];
  const out: Person[] = [];
  for (const item of value) {
    if (item === null || typeof item !== "object") continue;
    const entity = toEntityId((item as Record<string, unknown>).entity);
    const name = (item as Record<string, unknown>).name;
    if (entity !== null && typeof name === "string" && name.trim()) out.push({ entity, name });
  }
  return out;
}

/** `POST /v1/people/group`'s answer: one person number per name sent, and the
 *  name of each person, from a gateway that sends them (rules-engine#233, #248). */
export interface Grouping {
  entity: number[];
  people: Person[];
}

/** A people-grouping answer for `count` names; a malformed one throws. */
export function grouping(payload: Record<string, unknown>, count: number): Grouping {
  return { entity: peopleNumbers(payload, count), people: toPeople(payload.people) };
}

/**
 * The `entity` list of a people-grouping answer, one whole number per name
 * sent; anything else throws rather than mis-numbering people.
 */
export function peopleNumbers(payload: Record<string, unknown>, count: number): number[] {
  const numbers = payload.entity;
  if (!Array.isArray(numbers) || numbers.length !== count || numbers.some(n => toEntityId(n) === null)) {
    throw new CloudError("malformed answer from /v1/people/group");
  }
  return numbers as number[];
}
