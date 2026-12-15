/**
 * The euRedact core, imported from its source in this repository and bundled
 * into the node at build time (scripts/build.mjs): n8n Cloud accepts no runtime
 * dependencies. Only the modules the node needs, never the package index,
 * which would pull in the fetch-based cloud clients (rules-engine#242).
 */

export { EuRedact, restore, type CloudTransport, type RestoreSource } from "../../vendor/euredact-ts/src/sdk";
export { EntityType, type Detection, type Person, type RedactResult, type Review } from "../../vendor/euredact-ts/src/types";
export {
  CloudError,
  InferenceFailedError,
  InsufficientCreditsError,
  QuotaExceededError,
  RateLimitedError,
  TooLargeError,
} from "../../vendor/euredact-ts/src/cloud/errors";
export {
  cloudErrorFor,
  failedJobError,
  isQuota,
  jobFailed,
  grouping,
  type Grouping,
  toResult,
  type WireResult,
} from "../../vendor/euredact-ts/src/cloud/wire";
export { VERSION as SDK_VERSION } from "../../vendor/euredact-ts/src/version";
