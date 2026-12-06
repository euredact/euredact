/**
 * Shared conformance suite — the same vectors run against the Python SDK.
 *
 * `conformance/vectors.json` at the repository root is language-neutral: input
 * plus expected detections, no Python or JavaScript detail. Both SDKs run it,
 * so a behavioural difference between them fails a test instead of going
 * unnoticed until someone diffs two corpora.
 *
 * The Python side is `euredact-python/tests/test_conformance.py`. When you add
 * a case there, both suites pick it up automatically.
 */

import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { EuRedact, type RedactOptions } from "../sdk.js";
import { configure, reset as resetCloud } from "../cloud/config.js";
import type { RedactResult } from "../types.js";

interface Case {
  id: string;
  text: string;
  countries: string[] | null;
  mustDetect?: Record<string, string[]>;
  mustNotDetect?: string[];
  options?: Pick<RedactOptions, "allowlist" | "allowlistDomains" | "excludeTypes" | "allowPatterns"
    | "maskStyle" | "maskChar" | "tokenize" | "tokenKey" | "groupNames">;
  customPatterns?: Array<{ name: string; pattern: string; validator?: string; context?: string[] }>;
  expectRules?: Record<string, string>;
  /** The service's job response; the case runs in cloud mode against it. */
  cloudResponse?: unknown;
  expectRedactedText?: string;
}

const here = dirname(fileURLToPath(import.meta.url));
const vectorsPath = resolve(here, "../../../conformance/vectors.json");

if (!existsSync(vectorsPath)) {
  console.error(`conformance vectors not found at ${vectorsPath}`);
  process.exit(1);
}

const cases: Case[] = JSON.parse(readFileSync(vectorsPath, "utf-8")).cases;
const sdk = new EuRedact();

let passed = 0;
const failures: string[] = [];

function check(name: string, fn: () => void): void {
  try {
    fn();
    passed++;
  } catch (e) {
    failures.push(`${name}\n      ${e instanceof Error ? e.message.split("\n")[0] : e}`);
  }
}

function run(c: Case): RedactResult {
  let target = sdk;
  if (c.customPatterns?.length) {
    // Registrations are per instance, so a case that makes some gets its own.
    target = new EuRedact();
    for (const p of c.customPatterns) target.addCustomPattern(p.name, p.pattern, { validator: p.validator ?? null, context: p.context ?? null });
  }
  return target.redact(c.text, {
    countries: c.countries,
    detectDates: true,
    cache: false,
    ...(c.options ?? {}),
  });
}

function detectionsByType(result: RedactResult): Record<string, string[]> {
  const byType: Record<string, string[]> = {};
  for (const d of result.detections) {
    const t = d.entityType as string;
    (byType[t] ??= []).push(d.text);
  }
  return byType;
}

function expect(c: Case, result: RedactResult): void {
    const got = detectionsByType(result);
    if (c.expectRedactedText !== undefined) {
      assert.equal(result.redactedText, c.expectRedactedText, "redacted text mismatch");
    }
    for (const etype of c.mustNotDetect ?? []) {
      assert.deepEqual(got[etype] ?? [], [], `expected no ${etype}, got ${JSON.stringify(got[etype])}`);
    }
    for (const [etype, expected] of Object.entries(c.mustDetect ?? {})) {
      assert.deepEqual(got[etype] ?? [], expected, `${etype} mismatch`);
    }
}

// Cloud cases: the service's answer is given by the case, served by a fetch
// stub, and redactAsync runs mode "cloud" against it.
for (const c of cases.filter((c) => c.cloudResponse !== undefined)) {
  const realFetch = globalThis.fetch;
  configure({ apiKey: "erk_conformance", baseUrl: "https://api.test" });
  globalThis.fetch = (async () => new Response(JSON.stringify(c.cloudResponse),
    { status: 200, headers: { "Content-Type": "application/json" } })) as typeof fetch;
  try {
    const result = await new EuRedact().redactAsync(c.text, {
      countries: c.countries, mode: "cloud", cache: false, ...(c.options ?? {}),
    });
    check(c.id, () => expect(c, result));
  } catch (e) {
    check(c.id, () => { throw e; });
  } finally {
    globalThis.fetch = realFetch;
    resetCloud();
  }
}

for (const c of cases.filter((c) => c.cloudResponse === undefined)) {
  check(c.id, () => {
    const result = run(c);
    const got = detectionsByType(result);
    if (c.expectRedactedText !== undefined) {
      assert.equal(result.redactedText, c.expectRedactedText, "redacted text mismatch");
    }
    for (const etype of c.mustNotDetect ?? []) {
      assert.deepEqual(got[etype] ?? [], [], `expected no ${etype}, got ${JSON.stringify(got[etype])}`);
    }
    for (const [etype, expected] of Object.entries(c.mustDetect ?? {})) {
      assert.deepEqual(got[etype] ?? [], expected, `${etype} mismatch`);
    }
    const rules = new Map(result.detections.map((d) => [d.text, d.rule]));
    for (const [value, rule] of Object.entries(c.expectRules ?? {})) {
      assert.equal(rules.get(value), rule, `rule of ${JSON.stringify(value)} mismatch`);
    }
  });
}

check("vector ids are unique", () => {
  const ids = cases.map(c => c.id);
  assert.equal(ids.length, new Set(ids).size);
});

check("every case asserts something", () => {
  for (const c of cases) {
    assert.ok(c.mustDetect || c.mustNotDetect || c.expectRedactedText !== undefined, `${c.id} asserts nothing`);
  }
});

console.log(`\nconformance: ${passed} passed, ${failures.length} failed (${cases.length} shared vectors)`);
if (failures.length > 0) {
  console.log("\nFAILURES:");
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
