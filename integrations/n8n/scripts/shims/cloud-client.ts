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

export class CloudClient {
  constructor() {
    throw new Error("the n8n node sends through its own transport; CloudClient is not bundled");
  }
}
