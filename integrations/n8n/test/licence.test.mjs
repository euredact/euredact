// The package is MIT, as n8n's verification requires, and every copy of the
// bundled BIC data carries SWIFT's notice for the version bundled, as the
// BIC/LEI Mapping Table License Agreement requires.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { pkg } from "./helpers.mjs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const gleif = read("../vendor/euredact-ts/src/rules/bicGleif.ts");
const NOTICE = JSON.parse(gleif.match(/^export const NOTICE = (".*");$/m)[1]);
const VERSION = JSON.parse(gleif.match(/^export const VERSION = (".*");$/m)[1]);
const LICENSE = read("../LICENSE");
const BUNDLE = read("../dist/nodes/Euredact/Euredact.node.js");

test("the package is MIT and ships its LICENSE", () => {
  assert.equal(pkg.license, "MIT");
  assert.ok(pkg.files.includes("LICENSE"));
  assert.match(LICENSE, /^MIT License\n/);
  assert.match(LICENSE, /The euRedact core compiled into this package \(dist\/\) is part of the Software/);
});

test("LICENSE ends with SWIFT's notice for the bundled version", () => {
  assert.match(NOTICE, new RegExp(`^SWIFT © and database rights ${VERSION}\\. All rights reserved\\.`));
  assert.ok(LICENSE.endsWith(`\n${NOTICE}\n`), "LICENSE notice differs from the core's");
});

test("the node bundle opens with SWIFT's notice", () => {
  const header = BUNDLE.slice(0, BUNDLE.indexOf("*/"));
  assert.ok(BUNDLE.startsWith("/*!\n"));
  assert.match(header, new RegExp(`${pkg.name} ${pkg.version.replace(/\./g, "\\.")}\\. MIT licence`));
  for (const line of NOTICE.split("\n")) assert.ok(header.includes(` * ${line}\n`), `missing: ${line}`);
});

test("the bundle does carry the BIC data the notice is for", () => {
  assert.ok(BUNDLE.includes("ABNA"), "no BIC prefixes in the bundle");
});
