// Builds the node into dist/ with the euRedact core bundled in.
//
// n8n Cloud accepts only community nodes without runtime dependencies, so the
// rules engine from vendor/euredact-ts/src is compiled into each entry point
// rather than depended on. Two of its modules are swapped for build-time
// substitutes (scripts/shims/), because the n8n scanner lints every .js file in
// the package and forbids what they use (rules-engine#242):
//
// - platform.js reads files for the batch store and imports node:fs, node:os,
//   node:path and node:zlib. The node needs only hashing and random numbers,
//   which the substitute takes from `crypto`.
// - cloud/client.js is the fetch-based CloudClient, built on globalThis.fetch,
//   setTimeout and the module-global configure(). The node sends through its
//   own transport (nodes/Euredact/transport.ts), so the substitute keeps only
//   the uuid() that chunking imports.
//
// console calls in the core (two warnings) are dropped: the scanner forbids
// console, and the node reports through n8n.
//
// The core carries BIC6 prefixes from SWIFT's BIC/LEI Mapping Table, whose
// licence requires SWIFT's notice on every copy, in whole or in part. esbuild
// strips the comment that carries it in the core, so the notice is written at
// the top of the node bundle, taken from the core so it names the version
// bundled. LICENSE carries the same text (scripts/refresh_bic_registry.py).

import { build } from "esbuild";
import { copyFileSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
// The core's sources: in the euRedact monorepo a symlink to euredact-ts/src, in
// the node's own repository the files the node uses (scripts/export.sh,
// rules-engine#285). esbuild resolves symlinks, so the shims are matched on the
// real path.
const core = realpathSync(resolve(root, "vendor/euredact-ts/src"));
const pkg = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));

const SHIMS = [
  [resolve(core, "platform.ts"), resolve(here, "shims/platform.ts")],
  [resolve(core, "cloud/client.ts"), resolve(here, "shims/cloud-client.ts")],
];

const substitute = {
  name: "euredact-core-substitutes",
  setup(b) {
    b.onResolve({ filter: /(?:^|\/)(?:platform|client)\.js$/ }, (args) => {
      const target = resolve(args.resolveDir, args.path.replace(/\.js$/, ".ts"));
      const shim = SHIMS.find(([from]) => from === target);
      return shim ? { path: shim[1] } : undefined;
    });
  },
};

await build({
  entryPoints: {
    "nodes/Euredact/Euredact.node": resolve(root, "nodes/Euredact/Euredact.node.ts"),
    "credentials/EuredactApi.credentials": resolve(root, "credentials/EuredactApi.credentials.ts"),
  },
  outdir: resolve(root, "dist"),
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node18",
  external: ["n8n-workflow"],
  drop: ["console"],
  define: { __N8N_NODE_VERSION__: JSON.stringify(pkg.version) },
  loader: { ".svg": "copy" },
  plugins: [substitute],
  logLevel: "warning",
});

// Icons and the codex file sit next to the node, where n8n looks for them.
for (const file of ["euredact.svg", "euredact.dark.svg", "Euredact.node.json"]) {
  copyFileSync(resolve(root, "nodes/Euredact", file), resolve(root, "dist/nodes/Euredact", file));
}

const gleif = readFileSync(resolve(core, "rules/bicGleif.ts"), "utf8");
const notice = JSON.parse(gleif.match(/^export const NOTICE = (".*");$/m)[1]);
const bundle = resolve(root, "dist/nodes/Euredact/Euredact.node.js");
const banner = [
  `${pkg.name} ${pkg.version}. MIT licence, see LICENSE.`,
  "",
  "Bundles BIC6 prefixes derived from the BIC/LEI Mapping Table, published by",
  "GLEIF (https://www.gleif.org) and developed by SWIFT, used under the BIC/LEI",
  "Mapping Table License Agreement:",
  "",
  ...notice.split("\n"),
];
writeFileSync(bundle, `/*!\n${banner.map((line) => ` * ${line}`.trimEnd()).join("\n")}\n */\n` + readFileSync(bundle, "utf8"));
