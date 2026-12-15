# vendor

What the n8n node compiles in from the euRedact monorepo (rules-engine#285):

- `euredact-ts/src`: the euRedact core's TypeScript sources, bundled into the
  node at build time;
- `conformance/vectors.json`: the shared conformance vectors the tests run.

- **In the monorepo:** these are symlinks to `euredact-ts/src` and
  `conformance/vectors.json`.
- **In github.com/euredact/n8n-nodes-euredact:** they are copies, written by
  `scripts/export.sh`, and `SOURCE` names the monorepo commit they came from.
  The copy holds only the core files the node uses. `platform.ts` and
  `cloud/client.ts` are the node's own versions from `scripts/shims`: the
  build substitutes those anyway, since n8n Cloud allows no file system and no
  `fetch` of the node's own.

Change the core in the monorepo, not in the copy.
