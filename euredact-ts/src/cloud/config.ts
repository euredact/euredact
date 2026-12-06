/** [CLOUD EXTENSION] Cloud tier configuration. */

import { VERSION } from "../version.js";

export const DEFAULT_BASE_URL = "https://api.euredact.dev";

/**
 * How long to wait for a single document. The service holds a connection open
 * for its sync window and then hands back a job handle, so this has to exceed
 * that window or the client abandons requests the service is about to answer.
 */
export const DEFAULT_TIMEOUT_MS = 90_000;

/**
 * Total wall-clock budget for a document that outlives the sync window and has
 * to be polled. Cold-starting a GPU node and loading an ~18 GB checkpoint takes
 * minutes, and an async job absorbs that invisibly — but not forever.
 */
export const DEFAULT_POLL_TIMEOUT_MS = 900_000;

export const DEFAULT_MAX_RETRIES = 3;

export interface CloudConfig {
  apiKey: string;
  baseUrl: string;
  timeoutMs: number;
  pollTimeoutMs: number;
  maxRetries: number;
  /** Extra headers, for a proxy or a self-hosted deployment. */
  headers: Record<string, string>;
}

export interface ConfigureOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  pollTimeoutMs?: number;
  maxRetries?: number;
  headers?: Record<string, string>;
  /**
   * The integration making the calls and its own version, `"n8n/0.1.0"` (falls
   * back to `EUREDACT_CLIENT`). Sent as the `X-Euredact-Client` header on every
   * request, so the service can tell which integration the traffic comes from.
   * The name is up to 32 lowercase letters, digits and hyphens; the version
   * after `/` up to 32 letters, digits and `.+-`. Anything else throws.
   */
  client?: string;
}

/** The header that names the integration calling the service. */
export const CLIENT_HEADER = "X-Euredact-Client";
/** The header that names the SDK and its version, sent with every request (rules-engine#235). */
export const SDK_HEADER = "X-Euredact-SDK";
/** Its value: `euredact-js/<version>`. */
export const SDK_NAME = `euredact-js/${VERSION}`;
/**
 * The integration's name and its own version: `n8n/0.1.0`. The name is
 * lowercase letters, digits and hyphens; the SDK's own name and version travel
 * in `X-Euredact-SDK`, so the name does not repeat them.
 */
const CLIENT_NAME = /^[a-z0-9][a-z0-9-]{0,31}\/[A-Za-z0-9][A-Za-z0-9.+-]{0,31}$/;

/** Hosts a plain-HTTP base URL may name: a gateway or TLS proxy on this machine. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Refuse a cloud address that would not use TLS. The API key and the text sent
 * must travel encrypted; plain `http` is allowed only to a loopback host, for a
 * local gateway or a TLS-terminating proxy on the same machine (rules-engine#86).
 */
export function requireSecureBaseUrl(baseUrl: string): void {
  // Parsed by hand rather than with `URL`: a runtime without that global would
  // otherwise refuse every address, https included, with a misleading message.
  const m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)/i.exec(baseUrl);
  if (m !== null) {
    const scheme = m[1].toLowerCase();
    const host = m[2].toLowerCase();
    if (scheme === "https" && host) return;
    if (scheme === "http" && LOOPBACK_HOSTS.has(host)) return;
  }
  throw new Error(
    `refusing cloud base URL ${JSON.stringify(baseUrl)}: it must start with https:// ` +
    "(plain http:// is allowed only to localhost, 127.0.0.1 or ::1), because the " +
    "API key and document text would otherwise travel unencrypted",
  );
}

let config: CloudConfig | null = null;

/** Read an env var where there is an environment to read. Browsers have none. */
function env(name: string): string | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env?.[name];
}

/**
 * Configure the cloud tier.
 *
 * Falls back to `EUREDACT_API_KEY` and `EUREDACT_BASE_URL` so a key never has
 * to be written into source to get started.
 */
export function configure(options: ConfigureOptions = {}): CloudConfig {
  const apiKey = options.apiKey ?? env("EUREDACT_API_KEY") ?? "";
  if (!apiKey) {
    throw new Error(
      "no API key: pass configure({ apiKey }) or set EUREDACT_API_KEY",
    );
  }
  const baseUrl = (options.baseUrl ?? env("EUREDACT_BASE_URL") ?? DEFAULT_BASE_URL)
    .replace(/\/+$/, "");
  requireSecureBaseUrl(baseUrl);
  const client = options.client ?? (env("EUREDACT_CLIENT") || undefined);
  if (client !== undefined && !CLIENT_NAME.test(client)) {
    throw new Error(
      "client must be an integration name and its version such as 'n8n/0.1.0': up to 32 " +
      "lowercase letters, digits and hyphens, '/', then up to 32 letters, digits and .+-; " +
      `got ${JSON.stringify(client)}`,
    );
  }
  config = {
    apiKey,
    baseUrl,
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    pollTimeoutMs: options.pollTimeoutMs ?? DEFAULT_POLL_TIMEOUT_MS,
    maxRetries: options.maxRetries ?? DEFAULT_MAX_RETRIES,
    headers: { ...(client ? { [CLIENT_HEADER]: client } : {}), ...(options.headers ?? {}) },
  };
  return config;
}

/** The active configuration, or null. Never throws. */
export function getConfig(): CloudConfig | null {
  return config;
}

/** Forget the configuration. Mainly for tests. */
export function reset(): void {
  config = null;
}
