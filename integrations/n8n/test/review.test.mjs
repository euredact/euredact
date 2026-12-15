// The service's confidence data for review processes (rules-engine#178, #283):
// a score and label per model span, and a review block per document.

import assert from "node:assert/strict";
import { test } from "node:test";

import { context, params, run, service } from "./helpers.mjs";

const TEXT = "Bas Verhoeven belde over de bestelling, IBAN NL91 ABNA 0417 1643 00.";

/** The service's answer for the text it was sent: one unsure name, and a review that marks it. */
function reviewing() {
  return service({ answer: (t) => {
    const at = [...t.slice(0, t.indexOf("Bas Verhoeven"))].length;
    return { job_id: "job-1", status: "succeeded", redacted_text: t, unlocated: [],
      entities: [{ start: at, end: at + 13, text: "Bas Verhoeven", type: "PERSON_NAME", source: "model",
                   entity: 1, confidence: "low", score: 0.62 }],
      review: { score: 0.31, recommended: true, basis: "threshold", flags: ["identifiers", "financial"],
                uncertain: [{ start: at, end: at + 13, type: "PERSON_NAME", score: 0.62 }] } };
  } });
}

const cloud = (over) => params({ text: TEXT, mode: "cloud", countries: ["NL"], ...over });

test("redact in cloud mode writes the review, without the unsure values", async () => {
  const [[item]] = await run(context([{}], cloud({}), { svc: reviewing() }));
  assert.deepEqual(item.json.review, {
    score: 0.31, recommended: true, basis: "threshold", flags: ["identifiers", "financial"],
    uncertain: [{ type: "PERSON_NAME", start: 0, end: 13, score: 0.62 }],
  });
  assert.ok(!JSON.stringify(item.json.review).includes("Bas Verhoeven"));
});

test("check writes the review beside its summary, without values", async () => {
  const [[item]] = await run(context([{}], cloud({ operation: "check" }), { svc: reviewing() }));
  assert.equal(item.json.review.recommended, true);
  assert.equal(item.json.review.uncertain[0].text, undefined);
  assert.ok(!JSON.stringify({ review: item.json.review, pd: item.json.personalData }).includes("Bas Verhoeven"));
});

test("detect carries each span's confidence and score, and the review with the unsure values", async () => {
  const [[item]] = await run(context([{}], cloud({ operation: "detect" }), { svc: reviewing() }));
  const name = item.json.detections.find((d) => d.type === "PERSON_NAME");
  assert.deepEqual([name.confidence, name.score], ["low", 0.62]);
  const iban = item.json.detections.find((d) => d.type === "BANK_ACCOUNT");
  assert.equal(iban.source, "rules");
  assert.equal(iban.score, undefined);
  assert.deepEqual(item.json.review.uncertain, [{ type: "PERSON_NAME", text: "Bas Verhoeven", start: 0, end: 13, score: 0.62 }]);
});

test("as an AI agent tool, the review is part of the result, without values", async () => {
  const c = context([{ toolCallId: "call_1" }], cloud({ operation: "check" }), { svc: reviewing(), nodeType: "n8n-nodes-euredact.euredactTool" });
  const [[item]] = await run(c);
  assert.deepEqual(Object.keys(item.json).sort(), ["personalData", "redacted", "review"]);
  assert.ok(!JSON.stringify(item.json).includes("Bas Verhoeven"));
});

test("local rules and a service that sends no review write no review", async () => {
  const [[local]] = await run(context([{}], params({ text: TEXT, countries: ["NL"] })));
  assert.equal(local.json.review, undefined);
  const [[plain]] = await run(context([{}], cloud({})));
  assert.equal(plain.json.review, undefined);
});
