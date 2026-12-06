/**
 * [CLOUD EXTENSION] The cloud client.
 *
 * Speaks to the euRedact inference service: a fine-tuned model asked only
 * *what did the rules miss?* The service returns located spans, so this
 * module's job is transport and translation, not detection.
 *
 * It sends the text it is given, as given. `redactAsync(text, { mode: "cloud" })`
 * is what runs the rules engine first and hands this client only the masked
 * text; call the client directly and whatever you pass is what leaves the
 * machine. The spans that come back index the text that was sent.
 *
 * Three things it hides from the caller:
 *
 * - **Whether the document finished inside the service's sync window.** A short
 *   document comes back on the original request; a long one, or one arriving
 *   while a GPU node is cold, returns a job handle and is polled. Callers
 *   should never write that branch, so `redact()` resolves either way.
 * - **Retries.** Every request carries an `Idempotency-Key`, so a retry after a
 *   timeout cannot produce a second job or a second usage row.
 * - **`Retry-After`.** When the service says how long to wait, that is obeyed
 *   rather than second-guessed with a backoff curve.
 *
 * Zero dependencies, like the rest of the package: this uses the platform's
 * own `fetch`.
 */

import {
  type CloudConfig,
  SDK_HEADER,
  SDK_NAME,
  getConfig,
  requireSecureBaseUrl,
} from "./config.js";
import {
  CloudError,
  InferenceFailedError,
  NotConfiguredError,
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
  type RedactResult,
  type Review,
  type Unlocated,
  type Usage,
  type UsageFactor,
} from "../types.js";

/** @internal Shared with cloud/account.ts. */
export const RETRY_STATUS = new Set([429, 500, 502, 503, 504]);
const MAX_BACKOFF_MS = 30_000;

/** One span as the service reports it. */
interface WireSpan {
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

interface WireResult {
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

export interface CloudRedactOptions {
  country: string;
  language?: string;
  priority?: "interactive" | "batch";
  idempotencyKey?: string;
  /** Injectable for tests. Defaults to the platform `fetch`. */
  fetchImpl?: typeof fetch;
}

/** @internal */
export function requireFetch(supplied?: typeof fetch): typeof fetch {
  const impl = supplied ?? (globalThis as { fetch?: typeof fetch }).fetch;
  if (typeof impl !== "function") {
    throw new NotConfiguredError(
      "the cloud tier needs a global fetch. Node 18+ provides one; on Node 16 " +
        "install a fetch polyfill (Account, Jobs and Batches also take a fetchImpl).",
    );
  }
  return impl;
}

/** @internal */
export function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/** @internal */
export function retryAfterMs(headers: Headers | undefined): number | null {
  const raw = headers?.get("Retry-After");
  if (!raw) return null;
  const seconds = Number(raw);
  // The HTTP-date form is legal too; fall back to backoff rather than parse it.
  return Number.isFinite(seconds) ? Math.max(0, seconds * 1000) : null;
}

/**
 * Full jitter. A synchronised retry storm from many clients is how a
 * recovering service is knocked back over.
 */
/** @internal */
export function backoffMs(attempt: number, retryAfter: number | null): number {
  if (retryAfter !== null) return Math.min(retryAfter, MAX_BACKOFF_MS);
  return Math.min(MAX_BACKOFF_MS, Math.random() * 2 ** attempt * 1000);
}

/** @internal */
export function uuid(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID();
  return `idem-${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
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

export function toResult(payload: WireResult, text: string): RedactResult {
  const offset = codePointOffsets(text);
  const detections: Detection[] = (payload.entities ?? []).map(span => ({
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
    inferredCountries: [],
    evidence: [],
    detectionMode: "declared",
    tokens: {},
    exempted: [],
    cloud: toCloudInfo(payload as Record<string, unknown>),
    review: toReview(payload.review, text),
  };
}

export class CloudClient {
  readonly config: CloudConfig;

  constructor(config?: CloudConfig | null) {
    const resolved = config ?? getConfig();
    if (resolved === null) throw new NotConfiguredError();
    // A config built by hand bypasses configure(), so check it here too.
    requireSecureBaseUrl(resolved.baseUrl);
    this.config = resolved;
  }

  private headers(idempotencyKey: string | null): Record<string, string> {
    return {
      Authorization: `Bearer ${this.config.apiKey}`,
      "Content-Type": "application/json",
      [SDK_HEADER]: SDK_NAME,
      // A retry after a timeout must not create a second job or a second usage
      // row. The key is per logical document, not per attempt.
      ...(idempotencyKey === null ? {} : { "Idempotency-Key": idempotencyKey }),
      ...this.config.headers,
    };
  }

  /**
   * Number `names` as people over a whole document (rules-engine#233):
   * `POST /v1/people/group` with the distinct person names of a document sent
   * in parts, in document order; the answer is one person number per name, as
   * the service numbers the people of a document sent whole. Not billed and
   * pure, so it is retried as reads are and needs no Idempotency-Key. A
   * gateway without the endpoint throws `NotFoundError`.
   */
  async groupPeople(names: string[], fetchImpl?: typeof fetch): Promise<number[]> {
    const doFetch = requireFetch(fetchImpl);
    const body = JSON.stringify({ names });
    for (let attempt = 0; ; attempt++) {
      let response: Response | undefined;
      let payload: WireResult = {};
      try {
        response = await this.withTimeout(doFetch, `${this.config.baseUrl}/v1/people/group`, {
          method: "POST",
          headers: this.headers(null),
          body,
        });
        payload = await readJson(response);
      } catch (e) {
        if (attempt >= this.config.maxRetries) {
          throw new CloudError(`cloud request failed: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
      if (response) {
        if (response.status === 200) return peopleNumbers(payload as Record<string, unknown>, names.length);
        if (!RETRY_STATUS.has(response.status) || attempt >= this.config.maxRetries) {
          this.raiseFor(response.status, payload);
        }
      }
      await sleep(backoffMs(attempt, retryAfterMs(response?.headers)));
    }
  }

  private raiseFor(status: number, payload: WireResult): never {
    throw cloudErrorFor(status, payload as Record<string, unknown>);
  }

  async redact(text: string, options: CloudRedactOptions): Promise<RedactResult> {
    const doFetch = requireFetch(options.fetchImpl);
    const key = options.idempotencyKey ?? uuid();
    const body = JSON.stringify({
      text,
      country: options.country.toUpperCase(),
      language: options.language ?? "",
      priority: options.priority ?? "interactive",
    });

    let attempt = 0;
    for (;;) {
      let response: Response | undefined;
      let payload: WireResult = {};
      try {
        response = await this.withTimeout(doFetch, `${this.config.baseUrl}/v1/redact`, {
          method: "POST",
          headers: this.headers(key),
          body,
        });
        payload = await readJson(response);
      } catch (e) {
        if (attempt >= this.config.maxRetries) {
          throw new CloudError(
            `cloud request failed: ${e instanceof Error ? e.message : String(e)}`,
          );
        }
      }

      if (response) {
        if (response.status === 202) {
          // Outlived the sync window. Location is where the answer will appear;
          // polling it is this client's job, not the caller's.
          const location =
            response.headers.get("Location") ??
            payload.location ??
            `/v1/jobs/${payload.job_id ?? ""}`;
          return toResult(await this.poll(doFetch, location, key), text);
        }
        if (response.status === 200) return toResult(payload, text);
        if (!RETRY_STATUS.has(response.status) || attempt >= this.config.maxRetries
            || (response.status === 429 && isQuota(payload as Record<string, unknown>))
            || jobFailed(response.status, payload as Record<string, unknown>)) {
          this.raiseFor(response.status, payload);
        }
      }

      await sleep(backoffMs(attempt, retryAfterMs(response?.headers)));
      attempt++;
    }
  }

  private async poll(
    doFetch: typeof fetch,
    location: string,
    key: string,
  ): Promise<WireResult> {
    const url = location.startsWith("http")
      ? location
      : `${this.config.baseUrl}${location}`;
    const deadline = Date.now() + this.config.pollTimeoutMs;
    let delay = 500;
    for (;;) {
      const response = await this.withTimeout(doFetch, url, {
        method: "GET",
        headers: this.headers(key),
      });
      const payload = await readJson(response);
      if (response.status === 200 && payload.redacted_text !== undefined) {
        return payload;
      }
      // The job failed: polling on until the deadline told the caller, 15
      // minutes later, that it timed out (rules-engine#184).
      if (jobFailed(response.status, payload as Record<string, unknown>)) {
        throw failedJobError(payload as Record<string, unknown>, url.replace(/\/+$/, "").split("/").pop() || null);
      }
      if (response.status !== 200 && !RETRY_STATUS.has(response.status)) {
        this.raiseFor(response.status, payload);
      }
      if (Date.now() >= deadline) {
        throw new CloudError(
          `document did not complete within ${Math.round(
            this.config.pollTimeoutMs / 1000,
          )}s (${url})`,
        );
      }
      const after = retryAfterMs(response.headers);
      await sleep(after ?? delay);
      delay = Math.min(delay * 1.5, 5000);
    }
  }

  private async withTimeout(
    doFetch: typeof fetch,
    url: string,
    init: RequestInit,
  ): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);
    try {
      return await doFetch(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * The `entity` list of a people-grouping answer, one whole number per name
 * sent; anything else throws rather than mis-numbering people.
 */
function peopleNumbers(payload: Record<string, unknown>, count: number): number[] {
  const numbers = payload.entity;
  if (!Array.isArray(numbers) || numbers.length !== count || numbers.some(n => toEntityId(n) === null)) {
    throw new CloudError("malformed answer from /v1/people/group");
  }
  return numbers as number[];
}

/** @internal */
export async function readJson(response: Response): Promise<WireResult> {
  try {
    const data = await response.json();
    return data && typeof data === "object" ? (data as WireResult) : {};
  } catch {
    return {};
  }
}
