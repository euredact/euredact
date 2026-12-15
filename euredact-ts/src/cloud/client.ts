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
import { CloudError, NotConfiguredError } from "./errors.js";
import type { RedactResult } from "../types.js";
import {
  type WireResult,
  cloudErrorFor,
  failedJobError,
  isQuota,
  jobFailed,
  grouping,
  type Grouping,
  toResult,
} from "./wire.js";

// Re-exported from their new home, for the modules and tests that import them
// from here.
export {
  codePointOffsets,
  isInteger,
  toUsage,
  toCloudInfo,
  isQuota,
  jobFailed,
  failedJobError,
  cloudErrorFor,
  toEntityId,
  toScore,
  toReview,
  toResult,
} from "./wire.js";

/** @internal Shared with cloud/account.ts. */
export const RETRY_STATUS = new Set([429, 500, 502, 503, 504]);
const MAX_BACKOFF_MS = 30_000;

/** The most countries one request takes: the gateway's own ceiling. */
export const MAX_COUNTRIES = 16;

/**
 * `country` and `countries` as one list, upper case, first seen first
 * (rules-engine#209). Empty is a request without a country: the service then
 * infers the countries, as local mode does (rules-engine#279).
 */
export function countryList(country?: string, countries?: readonly string[]): string[] {
  const out: string[] = [];
  for (const c of [...(country ? [country] : []), ...(countries ?? [])]) {
    const code = String(c).trim().toUpperCase();
    if (code && !out.includes(code)) out.push(code);
  }
  if (out.length > MAX_COUNTRIES) throw new Error(`a cloud request takes at most ${MAX_COUNTRIES} countries, not ${out.length}`);
  return out;
}

export interface CloudRedactOptions {
  /** One country; or `countries` for a document that spans several: the
   *  gateway's rules pass runs all of them, at most 16 (rules-engine#209). */
  country?: string;
  countries?: readonly string[];
  /** The countries were inferred, not named by the caller: the service stores
   *  them so. Sent only with countries, and never as false (rules-engine#279). */
  countriesInferred?: boolean;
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

/** Options for `CloudClient.groupPeople` (rules-engine#247). */
export interface GroupPeopleOptions {
  /** Each name's part; with `groups`, one entry per name. */
  parts?: number[];
  /** Each name's number in its part, null for a name it left on its own. */
  groups?: Array<number | null>;
  /** With `parts`: each row's person as its part named them, null when it did
   *  not; the answer then names the people of the whole document (rules-engine#248). */
  bases?: Array<string | null>;
  fetchImpl?: typeof fetch;
}

function groupBody(names: string[], options: GroupPeopleOptions): Record<string, unknown> {
  const { parts, groups, bases } = options;
  if ((parts === undefined) !== (groups === undefined)) throw new Error("parts and groups come together");
  if (bases !== undefined && (parts === undefined || bases.length !== names.length)) {
    throw new Error("bases come with parts, one entry per name");
  }
  if (parts === undefined || groups === undefined) return { names };
  if (parts.length !== names.length || groups.length !== names.length) {
    throw new Error("parts and groups need one entry per name");
  }
  return bases === undefined ? { names, parts, groups } : { names, parts, groups, bases };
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
   * `POST /v1/people/group` with the person names of a document sent in
   * parts; the answer is one person number per name, as the service numbers
   * the people of a document sent whole. With `parts` and `groups` each name
   * is a row as one part numbered it -- `parts[i]` the part, `groups[i]` that
   * part's number for it, null for a name it left on its own -- and the
   * service keeps each part's grouping and joins the parts
   * (rules-engine#247); a name may then repeat, once per part. `bases`, with
   * them, is each row's person as its part named them; the answer's `people`
   * names the people of the whole document (rules-engine#248). Without them,
   * the distinct names are numbered alone. Not billed and pure, so it is
   * retried as reads are and needs no Idempotency-Key. A gateway without the
   * endpoint throws `NotFoundError`; one that refuses `parts` throws
   * `CloudError` with status 422.
   */
  async groupPeople(names: string[], options: GroupPeopleOptions = {}): Promise<Grouping> {
    const doFetch = requireFetch(options.fetchImpl);
    const body = JSON.stringify(groupBody(names, options));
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
        if (response.status === 200) return grouping(payload as Record<string, unknown>, names.length);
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
    // One country goes as `country`, as every gateway has read it; several also
    // as `countries`, which the gateway merges with it (gateway #9). None:
    // neither field, and the service infers them (rules-engine#279).
    const codes = countryList(options.country, options.countries);
    const body = JSON.stringify({
      text,
      ...(codes.length > 0 ? { country: codes[0] } : {}),
      ...(codes.length > 1 ? { countries: codes } : {}),
      ...(options.countriesInferred && codes.length > 0 ? { countries_inferred: true } : {}),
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

/** @internal */
export async function readJson(response: Response): Promise<WireResult> {
  try {
    const data = await response.json();
    return data && typeof data === "object" ? (data as WireResult) : {};
  } catch {
    return {};
  }
}
