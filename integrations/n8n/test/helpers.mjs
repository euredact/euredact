// Shared by the tests: the built node (dist/), an n8n execute() context, and a
// scripted euRedact service behind n8n's request helper. Nothing here touches
// the network.

import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
export const { Euredact } = require("../dist/nodes/Euredact/Euredact.node.js");
export const { EuredactApi } = require("../dist/credentials/EuredactApi.credentials.js");
export const pkg = require("../package.json");

export const DOC = "Bas Verhoeven, IBAN NL91 ABNA 0417 1643 00, mail bas@example.nl";
export const KEY = "test-token-key-0123456789";
export const CREDENTIALS = { apiKey: "erk_test", baseUrl: "https://api.test", tokenKey: "" };

const json = (statusCode, body, headers = {}) => ({ statusCode, headers, body });

/** The service's answer for the text it was sent: what `finds` lists, wherever it occurs. */
export function answerFor(text, finds = [["Bas Verhoeven", "PERSON_NAME", 1], ["diabetes", "MEDICAL_CONDITION"]]) {
  const entities = [];
  for (const [value, type, entity] of finds) {
    for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
      // The service counts code points.
      const cp = [...text.slice(0, at)].length;
      entities.push({ start: cp, end: cp + [...value].length, text: value, type, source: "model",
        ...(entity === undefined ? {} : { entity }) });
    }
  }
  return { job_id: "job-1", status: "succeeded", redacted_text: text, entities, unlocated: [] };
}

/**
 * A scripted service. `script` is a list of responses served in order for the
 * first requests (an Error is thrown, as a dropped connection is); after it,
 * /v1/redact answers with `answer(text)`, /v1/people/group numbers the names,
 * and a job poll answers for the text of the request that started it.
 */
export function service({ script = [], answer = (text) => answerFor(text), group = null } = {}) {
  const calls = [];
  let lastText = "";
  const handler = async (credential, options) => {
    calls.push({ credential, ...options });
    if (options.method === "POST" && options.url.endsWith("/v1/redact")) lastText = options.body.text;
    const step = script[calls.length - 1];
    if (step instanceof Error) throw step;
    if (step) return step;
    if (options.url.endsWith("/v1/people/group")) {
      return json(200, { entity: group ? group(options.body.names) : options.body.names.map((_, i) => i + 1) });
    }
    return json(200, answer(lastText));
  };
  return { calls, handler, redacts: () => calls.filter((c) => c.method === "POST" && c.url.endsWith("/v1/redact")) };
}

/** An n8n execute() context for `items`, with `params` (or a function of the item index). */
export function context(items, params, { credentials = CREDENTIALS, svc = service(), continueOnFail = false, nodeType = "n8n-nodes-euredact.euredact" } = {}) {
  return {
    svc,
    ctx: {
      // An item may carry binary data under `$binary`, as n8n items do under `binary`.
      getInputData: () => items.map(({ $binary, ...json }) => ($binary ? { json, binary: $binary } : { json })),
      getNodeParameter: (name, i, fallback) => {
        const value = typeof params === "function" ? params(i)[name] : params[name];
        return value === undefined ? fallback : value;
      },
      getCredentials: async () => {
        if (!credentials) throw new Error("Node does not have any credentials set");
        return credentials;
      },
      continueOnFail: () => continueOnFail,
      // As an AI Agent's tool, n8n runs the node under the type "…euredactTool".
      getNode: () => ({ id: "1", name: "euRedact", type: nodeType, typeVersion: 1, position: [0, 0], parameters: {} }),
      helpers: { httpRequestWithAuthentication: svc.handler },
    },
  };
}

export const run = (c) => new Euredact().execute.call(c.ctx);

/**
 * Redact, Detect or Check parameters with the defaults the node's UI starts
 * from. `countries` may be given at the top for brevity; it goes under
 * `options`, where the node reads it.
 */
export const params = ({ countries, options = {}, ...over } = {}) => ({ operation: "redact", text: DOC, mode: "rules",
  replacement: "label", stableTokens: false, lookFor: "all", types: [], ...over,
  options: countries === undefined ? options : { countries, ...options } });
