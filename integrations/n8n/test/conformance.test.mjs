// The shared conformance vectors (conformance/vectors.json), which both SDKs
// must pass, run through the built node: Detect for what must and must not be
// found (and the rule behind it), Redact for the exact output. This is what
// shows the bundle -- the core compiled into the node, with platform.js and
// the cloud client swapped at build time -- gives the SDKs' results, and that
// the node's own option mapping (Countries, Allowlist, Ignore Types,
// Replacement, the credential's token key) changes nothing.
//
// A vector needing an option the node does not offer (allowlist domains,
// allow patterns, custom patterns) is skipped and counted.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { context, params, run, service } from "./helpers.mjs";

const VECTORS = JSON.parse(readFileSync(new URL("../vendor/conformance/vectors.json", import.meta.url), "utf8")).cases;
const UNSUPPORTED = ["allowlistDomains", "allowPatterns"];

function unsupported(v) {
  if (v.customPatterns?.length) return "custom patterns";
  const o = v.options ?? {};
  const name = UNSUPPORTED.find((k) => o[k] !== undefined);
  if (name) return name;
  // Random tokens cannot match a fixed expectation; every token vector is keyed.
  if (o.tokenize && !o.tokenKey && v.expectRedactedText !== undefined) return "unkeyed tokens";
  return null;
}

/** The node's parameters and credential for a vector. */
function nodeSetup(v, operation) {
  const o = v.options ?? {};
  const replacement = o.tokenize ? "token" : o.maskStyle && o.maskStyle !== "label" ? o.maskStyle : "label";
  const p = params({
    operation,
    text: v.text,
    mode: v.cloudResponse ? "cloud" : "rules",
    countries: v.countries ?? [],
    replacement,
    stableTokens: Boolean(o.tokenKey),
    lookFor: "all",
    options: {
      // The TS conformance runner detects dates in every vector.
      detectDates: true,
      ...(o.allowlist ? { allowlist: o.allowlist.join(", ") } : {}),
      ...(o.excludeTypes ? { excludeTypes: o.excludeTypes } : {}),
      ...(o.maskChar ? { maskChar: o.maskChar } : {}),
      ...(o.groupNames !== undefined ? { groupNames: o.groupNames } : {}),
    },
  });
  const credentials = { apiKey: "erk_test", baseUrl: "https://api.test", tokenKey: o.tokenKey ?? "" };
  const svc = service({ answer: () => v.cloudResponse });
  return context([{}], p, { credentials, svc });
}

let ran = 0;
const skipped = {};

for (const v of VECTORS) {
  const why = unsupported(v);
  if (why) {
    skipped[why] = (skipped[why] ?? 0) + 1;
    continue;
  }
  ran++;
  test(`conformance: ${v.id}`, async () => {
    if (v.mustDetect || v.mustNotDetect || v.expectRules) {
      const [[out]] = await run(nodeSetup(v, "detect"));
      const byType = {};
      for (const d of out.json.detections) (byType[d.type] ??= []).push(d.text);
      for (const [type, values] of Object.entries(v.mustDetect ?? {})) {
        assert.deepEqual(byType[type] ?? [], values, `${type} mismatch`);
      }
      for (const type of v.mustNotDetect ?? []) {
        assert.deepEqual(byType[type] ?? [], [], `expected no ${type}`);
      }
      const rules = new Map(out.json.detections.map((d) => [d.text, d.rule]));
      for (const [value, rule] of Object.entries(v.expectRules ?? {})) {
        assert.equal(rules.get(value), rule, `rule of ${JSON.stringify(value)}`);
      }
    }
    if (v.expectRedactedText !== undefined) {
      const [[out]] = await run(nodeSetup(v, "redact"));
      assert.equal(out.json.redacted, v.expectRedactedText);
    }
  });
}

test("conformance: nearly every vector runs through the node", () => {
  // Fails if a change to the vectors or the node silently drops coverage.
  assert.ok(ran >= VECTORS.length - 15, `ran ${ran} of ${VECTORS.length}; skipped ${JSON.stringify(skipped)}`);
  console.log(`conformance through the node: ${ran} of ${VECTORS.length} vectors; skipped ${JSON.stringify(skipped)}`);
});
