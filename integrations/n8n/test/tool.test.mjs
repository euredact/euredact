// The node as an AI Agent's tool (rules-engine#273). n8n runs it under the type
// "…euredactTool" with the agent's input item, the fields of every step before
// the agent included, merged with the call's arguments and its toolCallId. The
// agent sends the model the JSON of the node's first output, so that output
// must hold the call's result and nothing else.

import assert from "node:assert/strict";
import { test } from "node:test";

import { context, DOC, KEY, CREDENTIALS, params, run, service } from "./helpers.mjs";

const TOOL = "n8n-nodes-euredact.euredactTool";
// What reaches the tool after Redact (Reversible Token) and Restore upstream:
// the mapping, the people and the restored text, plus the call's own fields.
const UPSTREAM = {
  tokens: { PERSON_NAME_FJW2: "Sofie Janssens", BANK_ACCOUNT_5TC6: "BE68 5390 0754 7034", EMAIL_X4S7: "sofie.janssens@example.com" },
  people: [{ entity: 1, name: "Sofie Janssens", token: "PERSON_NAME_FJW2" }],
  restored: "Sofie Janssens, IBAN BE68 5390 0754 7034, sofie.janssens@example.com",
  Text: DOC,
  toolCallId: "call_1",
  $binary: { data: { data: "aGVsbG8=", mimeType: "text/plain" } },
};
const ORIGINALS = ["Sofie Janssens", "BE68 5390 0754 7034", "sofie.janssens@example.com"];

const asTool = (over, opts = {}) => context([UPSTREAM], params(over), { nodeType: TOOL, ...opts });

function assertOnly(item, keys) {
  assert.deepEqual(Object.keys(item.json).sort(), [...keys].sort());
  assert.equal(item.binary, undefined);
  const seen = JSON.stringify(item.json);
  for (const value of ORIGINALS) assert.ok(!seen.includes(value), `${value} reached the model`);
}

test("as a tool, Check returns its result only, never the incoming item's mapping, people or text", async () => {
  const [found, notFound] = await run(asTool({ operation: "check" }));
  assert.equal(found.length, 1);
  assert.equal(notFound.length, 0);
  assertOnly(found[0], ["personalData", "redacted"]);
  assert.equal(found[0].json.personalData.found, true);
});

test("as a tool, a Check that finds nothing still answers on the output the agent reads", async () => {
  const [found, notFound] = await run(asTool({ operation: "check", text: "Nothing personal here." }));
  assert.equal(notFound.length, 0);
  assertOnly(found[0], ["personalData", "redacted"]);
  assert.equal(found[0].json.personalData.found, false);
});

test("as a tool, Detect returns the detections only", async () => {
  const [[item]] = await run(asTool({ operation: "detect" }));
  assertOnly(item, ["detections"]);
});

test("as a tool, Redact with reversible tokens returns no mapping and no people", async () => {
  const svc = service();
  const [[item]] = await run(asTool({ replacement: "token", mode: "cloud", countries: ["NL"] }, { svc }));
  assertOnly(item, ["redacted"]);
  assert.ok(!item.json.redacted.includes("Bas Verhoeven"));
  assert.match(item.json.redacted, /PERSON_NAME_[A-Z0-9]+a/);
});

test("as a tool, Redact with the same token in every item returns no mapping", async () => {
  const [[item]] = await run(asTool({ replacement: "token", stableTokens: true }, { credentials: { ...CREDENTIALS, tokenKey: KEY } }));
  assertOnly(item, ["redacted"]);
  assert.match(item.json.redacted, /BANK_ACCOUNT_[A-Z0-9]{12}/);
});

test("as a tool, Restore refuses: the model would read the original values", async () => {
  await assert.rejects(
    run(asTool({ operation: "restore", text: "PERSON_NAME_FJW2 asked.", tokens: UPSTREAM.tokens })),
    /Restore is not available as an AI agent tool/);
});

test("as a tool under continue on fail, a failed call returns its error only", async () => {
  const [[item]] = await run(asTool({ operation: "restore", tokens: UPSTREAM.tokens }, { continueOnFail: true }));
  assertOnly(item, ["error"]);
});

test("on the canvas, results are still written beside the incoming item's fields", async () => {
  const [[item]] = await run(context([UPSTREAM], params({ replacement: "token" })));
  assert.equal(item.json.restored, UPSTREAM.restored);
  assert.equal(item.json.toolCallId, "call_1");
  assert.ok(item.binary);
  assert.ok(item.json.tokens && Object.keys(item.json.tokens).length > 0);
});
