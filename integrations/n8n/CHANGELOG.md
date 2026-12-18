# Changelog

All notable changes to `n8n-nodes-euredact`. The euRedact core bundled in each
release is named with it, since detection changes arrive through it.

## 0.1.5 (2026-12-18)

Bundles the same euRedact core as 0.1.4.

### Fixed

- **The Docs link opens euRedact's documentation** *(rules-engine#305)*. In
  n8n, the node's Docs link opened the package's npm page. n8n takes the link
  from the node's `documentationUrl` first and falls back to npm for a
  community node without one. The node now sets
  `https://euredact.dev/docs/n8n`, and the credential
  `https://euredact.dev/docs/n8n/credential`. The codex file names both too.

## 0.1.4 (2026-12-16)

It bundles the euRedact core from the monorepo at this release: 1.2.0 plus
the changes the SDKs release in 1.3, among them Cloud mode without a country
(rules-engine#279), masking that hides a value's length (#293), Restore and
inferred countries (#295) and review flags (#297).

### Added

- **Inferred countries** *(rules-engine#295)*. Without Countries, Check,
  Detect and Redact write `inferredCountries`, as
  `[{ "country": "BE", "score": 0.874 }]`, strongest first. The local rules
  infer them from identifiers in the text. In Cloud mode, when the text has
  none, the service infers them, since euredact-inference#470 is live. Not
  in a tool's answer to an AI Agent.

### Fixed

- **Base URL without `https://`** *(rules-engine#295)*. `api.euredact.dev`
  failed the credential test with a bare "ERR_INVALID_URL", and the node
  refused it. Without a scheme, `https://` is now assumed in both;
  `http://` is still only for localhost.
- **An empty Text says so** *(rules-engine#295)*. When the Text expression
  gave nothing for an item, such as a webhook body without that field, the
  item stopped with "Text must be a string". It now says "'Text' is empty"
  and points at the expression.
- **Restore** (from the core, rules-engine#295): tokens a model wrote in
  another case are restored, and a person's token with a letter the mapping
  doesn't have gets the person's full name, not the id's value with the
  letter glued on.
- **`review.flags` covers what the local rules masked** *(rules-engine#297)*.
  The flags came from the service alone, which sees the identifiers the local
  rules masked only as placeholders. A text whose IBAN was redacted had no
  `financial` flag. Now `flags` covers everything redacted.

### Development

- **n8n's lint command runs in a fresh clone** *(rules-engine#299)*. n8n's
  review asks submitters to check their package with
  `npx @n8n/node-cli@latest lint`. In a fresh clone of
  github.com/euredact/n8n-nodes-euredact, it failed with "Cannot find package
  '@n8n/node-cli'", because n8n's default `eslint.config.mjs` imports it from
  the project. The export now lists `@n8n/node-cli` 1.6.3 as a devDependency
  there, as n8n-nodes-starter does. The monorepo leaves it out (680 MB an
  install). The publish workflow lints with it.
- **Scanner pin:** `npm run scan`, the export and the publish workflow run
  `@n8n/scan-community-package` 1.7.0, the current release.

### Documentation

- In the README: LLMs guess salutations because tokens hide gender; redact
  before an AI Agent, not only through its tool, since in a live test a model
  called the tool with text it made up; and in n8n 2.x, sub-workflows and
  error workflows run only once published.

### Changed

- **Mask and Partial hide what they mask** *(rules-engine#293)*. They masked
  every letter in place, so a name's length showed, and Partial kept the end of
  every long value: "Bas Verhoeven" became `*** *****even`, `bas@example.nl`
  became `***@*****le.nl` (found in the live test of 0.1.3). Now only a card,
  account, phone or ID number keeps its format, and under Partial its last
  four. Anything else is `*****`, or `*****@***.**` for an e-mail address,
  whatever its length.

## 0.1.3 (2026-12-15)

The first release from github.com/euredact/n8n-nodes-euredact. It bundles the
euRedact core from the monorepo at this release: 1.2.0 plus Cloud mode without
a country (rules-engine#279), which the SDKs release in 1.3.

### Added

- **The service's confidence, for review processes** *(rules-engine#283)*.
  In Cloud mode, Check, Detect and Redact write `review`:
  - `score`, the probability that a value was missed;
  - `recommended` and `basis`, from the Workspace's review setting;
  - `flags`;
  - `uncertain`, the low-confidence spans. Check and Redact give these
    without their values; Detect gives them with.

  Detect's detections carry their `confidence` label, and the service's
  `score` for model spans. Local Rules and a service that sends no review write no
  `review`.

### Changed

- **Its own repository** *(rules-engine#285)*. The node is published from
  github.com/euredact/n8n-nodes-euredact, laid out as n8n's starter is, as
  n8n's verification asks. It is still developed in the euRedact monorepo and
  exported there, with the core files it compiles in under `vendor/`. n8n's
  linter (`n8n-node lint`) passes in strict mode.
- **Countries is an option** *(rules-engine#277)*. It is under **Options** in
  every mode, not a field of its own, as n8n's linter asks of any field that is
  not required, and it is optional in every mode.
  - **Existing workflows:** Countries set as a field is no longer read. Add it
    again under Options.
  - **Required fields:** Look For, Replacement and Same Token in Every Item are
    marked required. They always hold a value, so nothing changes in use.
- **Cloud mode without a country** *(rules-engine#281)*. The node no longer
  refuses it.
  - **Inferred locally:** it sends the countries the local rules inferred from
    the original text, strongest first, at most 16, with
    `"countries_inferred": true`, so the service records them as inferred. The
    masked text it sends leaves the service little to infer from.
  - **Nothing inferred:** it sends no country, and the service infers its own.
  - **A country you give** is sent as before, without the flag.
  - **Needs the gateway change euredact-inference#470.** Until it is deployed,
    the service refuses a text that shows no country, and the node says so:
    "The euRedact service needs a country for this text".
- **Scanner pin:** `npm run scan` runs `@n8n/scan-community-package` 1.6.1,
  the version n8n's review uses.

## 0.1.2 (2026-12-10)

Bundles euRedact core 1.2.0, as 0.1.1 did.

### Fixed

- **As an AI Agent tool, only the call's result reaches the model**
  *(rules-engine#273)*. n8n hands a tool the agent's input item, with the
  fields of every step before it, and sends the model the node's first output.
  The node copied that item into its output, so after a Redact (Reversible
  Token) and a Restore upstream, the model received the token mapping, the
  people and the restored text in clear.
  - As a tool, the output is now only the result: `personalData` and
    `redacted`, `detections`, or `redacted`. Never `tokens` or `people`, no
    input field, no binary.
  - A Check that finds nothing now answers on the output the agent reads. It
    went to Not Found, so the model got an empty result.
  - Restore refuses to run as a tool.
  - On the canvas nothing changes.

  Verified in n8n 2.50.7 with an AI Agent and a stand-in model that logs the
  tool result it receives.

- **README** *(rules-engine#271)*:
  - Under Continue On Fail, a failed item is `{ error }` alone, without the
    input's fields; the README said it kept them.
  - Check's default output field is `personalData`.
  - The conformance count is no longer quoted.

  The 0.1.1 entry below said "submitted for verification"; it is the version
  to submit, not yet submitted.

## 0.1.1 (2026-12-09)

Bundles euRedact core 1.2.0, as 0.1.0 did. The node is unchanged, except that
its requests now say `X-Euredact-Client: n8n/0.1.1`.

### Changed

- **Published by the GitHub workflow, with an npm provenance statement**
  *(rules-engine#269)*. n8n verifies only community nodes published that way;
  0.1.0 was published by hand, because npm's trusted publisher can be set up
  only for a package that already exists. This is the version to submit for
  verification.

## 0.1.0 (2026-12-09)

Bundles euRedact core 1.2.0. Published by hand, without provenance.

### Added

- **The euRedact node** *(rules-engine#242)*, with Detect, Redact and Restore.
  - **Restore** takes the Redact step's whole output or only its mapping.
    With the whole output it puts back one name per person, the full name
    without titles, in sentences the reply changed, and every value exactly
    elsewhere; Redact and Check write `people` beside `tokens` in Cloud mode
    *(rules-engine#248)*.
  - **Cloud mode takes several countries** for a document that spans them, as the SDK does *(rules-engine#209)*.
  - **Local rules** run on the n8n instance and send nothing. **Cloud** runs
    them first and sends only the text they leave to the euRedact service.
  - **Replacements:** label, mask, partial, and reversible tokens, optionally
    the same token in every item from a token key in the credential.
  - **Items:** every input item is processed. The output keeps the item's
    fields and adds the result, paired to its input item. Continue on fail
    gives a failed item its error and moves on.
  - **Cloud requests** go through n8n's request helper with the euRedact
    credential. They carry `X-Euredact-Client: n8n/<version>`, are retried on
    rate limits and server errors, and are polled when the service answers
    later.
  - **Check** routes each item to a **Found** or **Not Found** output, as
    n8n's If and Guardrails nodes do. The item is unchanged, plus a summary
    of the types found, never the values, and the text redacted from the same
    detection under the Replacement settings: one request to the service, so
    no Redact step is needed after it. **Look For** limits what counts,
    for Check and Detect, to the special categories of GDPR Art. 9 and 10
    (health, biometric, sensitive attributes including criminal data; Cloud
    mode only) or to selected types. An item that cannot be checked goes to
    Found.
  - **Binary data** on an item (an attached file) passes through every
    operation; it was dropped.
  - **A malformed answer** from the service (a 200 without `entities`, such as
    a proxy's HTML page) stops the item with "The euRedact service sent an
    answer this node cannot read". It used to count as "nothing found",
    leaving names in clear (rules-engine#246 tracks the same in the SDKs).
  - **A failed job** reads as "euRedact could not process this text", with
    the service's reason and the job ID. It was reported as three 502s in a
    row.
  - **Base URL** in the credential is empty by default, meaning euRedact
    Cloud. An enterprise gateway's own URL overrides it. The credential's test
    used the field as it was, and failed when it was empty; it now falls back
    too, and drops a trailing slash.
  - **In the editor:** the euRedact icon (the website's mark, with a dark
    variant), "Redact · Cloud"-style subtitles, Countries and Ignore Types as
    named pick-lists, notices on Detect (its output holds the values) and
    Restore (not for agents), and messages that say what happened and how to
    fix it, following n8n's UX guidelines.
  - Bundles euRedact core 1.2.0 from this repository at the same commit; no
    runtime dependencies.
  - **Detect Dates of Birth** is offered with Local Rules only. Cloud mode's
    local pass always masks the dates the rules can place, so the option did
    nothing there; the end-to-end matrix found it.
  - **Licence:** MIT, the bundled core included. The core's BIC prefixes come
    from SWIFT's BIC/LEI Mapping Table, whose licence requires SWIFT's notice
    on every copy: the build writes it, from the core, at the top of the node
    bundle, and `scripts/refresh_bic_registry.py` keeps the one in LICENSE on
    the version bundled. Tests fail if either differs from the core's.
