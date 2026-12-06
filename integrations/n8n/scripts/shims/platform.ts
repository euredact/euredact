/**
 * Build-time substitute for euredact-ts/src/platform.ts in the n8n node
 * (rules-engine#242). The same hashing and random numbers, from `crypto`,
 * which the n8n scanner allows; none of the batch store's file access.
 */

import { createHash, createHmac, randomInt } from "crypto";

export function sha256Hex(parts: string[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part, "utf8");
  return hash.digest("hex");
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac("sha256", key).update(message).digest());
}

export function randomIndex(n: number): number {
  return randomInt(n);
}
