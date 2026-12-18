// The node's description, read the way n8n reads it: n8n-workflow's own
// helpers resolve the outputs, the parameters, their issues and the active
// credential for every combination of Operation, Mode, Replacement, Look For
// and the stable-token switch. Plus structural checks on the description.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";

import { Euredact, EuredactApi, pkg } from "./helpers.mjs";

const require = createRequire(import.meta.url);
const { NodeHelpers, Workflow } = require("n8n-workflow");

const type = new Euredact();
const desc = type.description;
const TYPE = "n8n-nodes-euredact.euredact";

const nodeTypes = {
  getByName: () => type,
  getByNameAndVersion: () => type,
  getKnownTypes: () => ({}),
};

function node(parameters) {
  return { id: "1", name: "euRedact", type: TYPE, typeVersion: 1, position: [0, 0], parameters };
}

function resolved(parameters) {
  return NodeHelpers.getNodeParameters(desc.properties, parameters, true, false, node(parameters), desc);
}

const COMBOS = [];
for (const operation of ["check", "detect", "redact", "restore"]) {
  for (const mode of ["rules", "cloud"]) {
    for (const replacement of ["label", "mask", "partial", "token"]) {
      for (const lookFor of ["all", "special", "selected"]) {
        for (const stableTokens of [false, true]) {
          COMBOS.push({ operation, mode, replacement, lookFor, stableTokens });
        }
      }
    }
  }
}

test("outputs: Check has Found and Not Found, every other operation one", () => {
  for (const operation of ["check", "detect", "redact", "restore"]) {
    const n = node({ operation });
    const workflow = new Workflow({ nodes: [n], connections: {}, active: false, nodeTypes });
    const outputs = NodeHelpers.getNodeOutputs(workflow, n, desc);
    if (operation === "check") {
      assert.deepEqual(outputs.map((o) => o.displayName), ["Found", "Not Found"]);
      assert.ok(outputs.every((o) => o.type === "main"));
    } else {
      assert.equal(outputs.length, 1, operation);
    }
  }
});

test(`parameters resolve for all ${COMBOS.length} combinations, showing what each needs`, () => {
  for (const combo of COMBOS) {
    const p = resolved({ ...combo, text: "x" });
    assert.ok(p, JSON.stringify(combo));
    const shown = (name) => Object.prototype.hasOwnProperty.call(p, name);
    const reports = combo.operation === "check" || combo.operation === "detect";
    assert.equal(shown("mode"), combo.operation !== "restore", `mode in ${combo.operation}`);
    assert.equal(shown("tokens"), combo.operation === "restore");
    const writes = combo.operation === "check" || combo.operation === "redact";
    assert.equal(shown("replacement"), writes);
    assert.equal(shown("lookFor"), reports);
    assert.equal(shown("types"), reports && combo.lookFor === "selected");
    assert.equal(shown("stableTokens"), writes && combo.replacement === "token");
  }
});

test("a configured node has no parameter issues, and a missing Text or Types is an issue", () => {
  for (const combo of COMBOS) {
    const parameters = { ...combo, text: "={{ $json.body }}", tokens: "={{ $json.tokens }}", types: ["EMAIL"] };
    const issues = NodeHelpers.getNodeParametersIssues(desc.properties, node(resolved(parameters)), desc);
    assert.equal(issues, null, `${JSON.stringify(combo)}: ${JSON.stringify(issues)}`);
  }
  const noText = NodeHelpers.getNodeParametersIssues(desc.properties, node(resolved({ operation: "redact", text: "" })), desc);
  assert.ok(noText?.parameters?.text, "Text is required");
  const noTypes = NodeHelpers.getNodeParametersIssues(desc.properties, node(resolved({ operation: "check", text: "x", lookFor: "selected", types: [] })), desc);
  assert.ok(noTypes?.parameters?.types, "Types is required with Selected Types");
});

test("the credential is offered for everything but Restore", () => {
  for (const operation of ["check", "detect", "redact", "restore"]) {
    const active = NodeHelpers.getActiveCredentialTypes(node(resolved({ operation, text: "x" })), desc);
    assert.equal([...(active ?? [])].includes("euredactApi"), operation !== "restore", operation);
  }
});

test("every display condition names a parameter that exists, and a value it can take", () => {
  const byName = new Map();
  const walk = (props) => props.forEach((p) => { byName.set(p.name, p); if (p.options && p.type === "collection") walk(p.options); });
  walk(desc.properties);
  const check = (displayOptions, where) => {
    for (const rules of [displayOptions?.show, displayOptions?.hide]) {
      for (const [key, values] of Object.entries(rules ?? {})) {
        const target = byName.get(key.replace(/^\//, ""));
        assert.ok(target, `${where}: no parameter ${key}`);
        if (target.type === "options") {
          const allowed = target.options.map((o) => o.value);
          for (const v of values) assert.ok(allowed.includes(v), `${where}: ${key} has no value ${v}`);
        }
        if (target.type === "boolean") for (const v of values) assert.equal(typeof v, "boolean", `${where}: ${key}`);
      }
    }
  };
  for (const p of byName.values()) check(p.displayOptions, p.name);
  for (const c of desc.credentials) check(c.displayOptions, `credential ${c.name}`);
});

test("every parameter is described, named in Title Case, with unique option values", () => {
  const all = [];
  const walk = (props) => props.forEach((p) => { all.push(p); if (p.type === "collection") walk(p.options); });
  walk(desc.properties);
  for (const p of all) {
    // n8n's nodes describe each operation, not the Operation picker itself.
    if (p.type !== "notice" && p.name !== "operation") {
      assert.ok(p.description || p.type === "collection", `${p.name} has no description`);
    }
    assert.match(p.displayName, /^[A-Z]/, `${p.name}: ${p.displayName}`);
    if (p.type === "options" || p.type === "multiOptions") {
      const values = p.options.map((o) => o.value);
      assert.equal(new Set(values).size, values.length, `${p.name} repeats a value`);
      assert.ok(p.options.every((o) => o.name && o.name[0] === o.name[0].toUpperCase()), `${p.name} option names`);
    }
    if (p.type === "boolean") assert.match(p.description, /^Whether\b/, `${p.name}: booleans start with "Whether"`);
  }
});

test("every operation has an action, as the node creator lists them", () => {
  const op = desc.properties.find((p) => p.name === "operation");
  assert.deepEqual(op.options.map((o) => o.value), ["check", "detect", "redact", "restore"]);
  assert.ok(op.options.every((o) => /^[A-Z][a-z]+ /.test(o.action)), "sentence-case actions");
});

test("the package, the node and its codex agree", () => {
  const codex = JSON.parse(readFileSync(new URL("../dist/nodes/Euredact/Euredact.node.json", import.meta.url), "utf8"));
  assert.equal(codex.node, `${pkg.name}.${desc.name}`);
  // The Docs links go to euredact.dev: n8n opens the npm page when the node
  // gives none it reads (rules-engine#305).
  assert.equal(desc.documentationUrl, "https://euredact.dev/docs/n8n");
  assert.equal(codex.resources.primaryDocumentation[0].url, desc.documentationUrl);
  assert.equal(new EuredactApi().documentationUrl, "https://euredact.dev/docs/n8n/credential");
  assert.equal(codex.resources.credentialDocumentation[0].url, new EuredactApi().documentationUrl);
  assert.deepEqual(pkg.n8n.nodes, ["dist/nodes/Euredact/Euredact.node.js"]);
  assert.deepEqual(pkg.n8n.credentials, ["dist/credentials/EuredactApi.credentials.js"]);
  assert.deepEqual(desc.credentials.map((c) => c.name), [new EuredactApi().name]);
  assert.equal(pkg.license, "MIT");
  assert.deepEqual(pkg.dependencies ?? {}, {}, "no runtime dependencies");
  assert.deepEqual(pkg.peerDependencies, { "n8n-workflow": "*" });
  for (const icon of Object.values(desc.icon)) {
    const svg = readFileSync(new URL(`../dist/nodes/Euredact/${icon.replace("file:", "")}`, import.meta.url), "utf8");
    assert.match(svg, /^<svg [^>]*viewBox="0 0 512 512"/);
    assert.ok(!svg.includes("<text"), "no font-dependent text");
  }
});

test("the bundle requires only crypto and n8n-workflow, and uses no restricted global", () => {
  for (const file of ["nodes/Euredact/Euredact.node.js", "credentials/EuredactApi.credentials.js"]) {
    const js = readFileSync(new URL(`../dist/${file}`, import.meta.url), "utf8");
    const required = new Set([...js.matchAll(/require\("([^"]+)"\)/g)].map((m) => m[1]));
    for (const r of required) assert.ok(["crypto", "n8n-workflow"].includes(r), `${file} requires ${r}`);
    for (const g of [/\bglobalThis\b/, /\bprocess\.env\b/, /\bsetTimeout\(/, /\bsetInterval\(/,
      /\bconsole\.(?:log|warn|error|info|debug)\(/, /\b__dirname\b/, /\beval\(/]) {
      assert.ok(!g.test(js), `${file} uses ${g}`);
    }
  }
});

test("Base URL: empty means euRedact Cloud, in the node and in the credential's test", () => {
  const cred = new EuredactApi();
  const field = cred.properties.find((p) => p.name === "baseUrl");
  assert.equal(field.default, "");
  assert.equal(field.placeholder, "https://api.euredact.dev");
  // The test request's address, evaluated as n8n evaluates the expression.
  const expr = cred.test.request.baseURL.replace(/^=\{\{\s*/, "").replace(/\s*\}\}$/, "");
  const baseUrl = (value) => new Function("$credentials", `return ${expr};`)({ baseUrl: value });
  assert.equal(baseUrl(""), "https://api.euredact.dev");
  assert.equal(baseUrl(undefined), "https://api.euredact.dev");
  assert.equal(baseUrl("https://gw.example.com/euredact/"), "https://gw.example.com/euredact");
  assert.equal(baseUrl("https://gw.example.com"), "https://gw.example.com");
  assert.equal(baseUrl("api.euredact.dev"), "https://api.euredact.dev");
  assert.equal(baseUrl("gw.example.com/euredact/"), "https://gw.example.com/euredact");
  assert.equal(baseUrl("http://localhost:8080"), "http://localhost:8080");
  assert.equal(cred.test.request.url, "/v1/account");
});


test("Detect Dates of Birth is offered with local rules only: cloud mode always masks dates", () => {
  const options = desc.properties.find((p) => p.name === "options");
  const dates = options.options.find((p) => p.name === "detectDates");
  for (const operation of ["check", "detect", "redact"]) {
    for (const mode of ["rules", "cloud"]) {
      const root = resolved({ operation, mode, text: "x" });
      const shown = NodeHelpers.displayParameter({}, dates, node(root), desc, root);
      assert.equal(shown, mode === "rules", `${operation} ${mode}`);
    }
  }
});
