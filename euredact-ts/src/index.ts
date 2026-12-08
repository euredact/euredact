export { EntityType, DetectionSource, LEGACY_TYPE_ALIASES, canonicalType } from "./types.js";
export type { ChunkInfo, CloudInfo, CustomPattern, CustomValidator, Detection, Exemption, Person, RedactResult, Review, Unlocated, Usage, UsageFactor, CountryEvidence } from "./types.js";
export { DocumentContext } from "./rules/context.js";
export { EuRedact, restore, type CloudTransport, type RestoreSource, type CustomPatternOptions, type RedactOptions } from "./sdk.js";
export type { ChunkingOptions } from "./cloud/chunking.js";
// Not COUNTRY_CONFIGS, getBicRegistry or SEED_BIC6_PREFIXES: engine internals, and
// COUNTRY_CONFIGS is mutable (emptying it disabled detection). 1.0 freezes what is
// exported here (rules-engine#159).
export { setBicRegistry, type BicRegistryProvider } from "./rules/bicRegistry.js";
export {
  configure,
  getConfig,
  Account,
  CloudClient,
  CloudError,
  Batches,
  BatchError,
  CUSTOM_ID,
  Jobs,
  NotConfiguredError,
  NotFoundError,
  InferenceFailedError,
  InsufficientCreditsError,
  QuotaExceededError,
  RateLimitedError,
  ResultExpiredError,
  TooLargeError,
  type AccountSummary,
  type ApiClientOptions,
  type ApiKey,
  type Budget,
  type CreditEntry,
  type Credits,
  type Extra,
  type Job,
  type KeyRevocation,
  type KeyUsage,
  type UsageDay,
  type CloudConfig,
  type ConfigureOptions,
  type CloudRedactOptions,
  type Batch,
  type BatchDocument,
  type BatchResults,
  type BatchStore,
  type BatchesOptions,
  type Cipher,
  type DocumentOutcome,
} from "./cloud/index.js";

import { EuRedact, type RedactOptions } from "./sdk.js";
import type { CustomPattern, RedactResult } from "./types.js";
import type { CustomPatternOptions } from "./sdk.js";
import { COUNTRY_CONFIGS } from "./rules/countries/index.js";

let _instance: EuRedact | null = null;

function getInstance(): EuRedact {
  if (_instance === null) _instance = new EuRedact();
  return _instance;
}

export function availableCountries(): string[] {
  return Object.keys(COUNTRY_CONFIGS).filter(c => c !== "SHARED").sort();
}

export function redact(text: string, options?: RedactOptions): RedactResult {
  return getInstance().redact(text, options);
}

/**
 * Redact, awaiting the cloud tier when `mode: "cloud"` is asked for.
 *
 * `mode: "rules"` resolves immediately with exactly what `redact()` returns,
 * so a caller that may or may not use the cloud tier can hold one code path.
 */
export function redactAsync(
  text: string,
  options?: RedactOptions,
): Promise<RedactResult> {
  return getInstance().redactAsync(text, options);
}

export function addCustomPattern(name: string, pattern: string, options?: CustomPatternOptions): void {
  getInstance().addCustomPattern(name, pattern, options);
}

/** Remove every custom pattern registered as `name`; whether any was (rules-engine#223). */
export function removeCustomPattern(name: string): boolean {
  return getInstance().removeCustomPattern(name);
}

/** The custom patterns registered with `addCustomPattern`. */
export function customPatterns(): CustomPattern[] {
  return getInstance().customPatterns();
}

export function clear(): void {
  getInstance().clear();
}

export function redactBatch(texts: string[], options?: RedactOptions): RedactResult[] {
  return getInstance().redactBatch(texts, options);
}
