/**
 * Build-time substitute for euredact-ts/src/cloud/client.ts in the n8n node
 * (rules-engine#242). The node never uses the fetch-based CloudClient: it
 * hands every EuRedact instance its own transport. Only uuid(), which the
 * chunking module imports, is kept.
 */

import { randomUUID } from "crypto";

export function uuid(): string {
  return randomUUID();
}

function notBundled(): Promise<never> {
  return Promise.reject(new Error("the n8n node sends through its own transport; CloudClient is not bundled"));
}

export class CloudClient {
  // The transport's two methods, typed for sdk.ts, which the node's own
  // repository typechecks against this file (rules-engine#285). Never reached:
  // the constructor throws.
  redact: (...args: unknown[]) => Promise<never> = notBundled;
  groupPeople: (...args: unknown[]) => Promise<never> = notBundled;

  constructor() {
    throw new Error("the n8n node sends through its own transport; CloudClient is not bundled");
  }
}
