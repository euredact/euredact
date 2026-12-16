# euRedact

**European PII detection and redaction SDK** -- available for Python and Node.js.

**euRedact Core** is the open-source SDK: it runs on your machine and detects and redacts personally identifiable information across **31 European countries** using a two-pass rule engine: liberal pattern matching followed by checksum validation, context-aware suppression, and priority-based deduplication. Zero required dependencies in both languages.

## Quick Start

### Python

```bash
pip install euredact
```

```python
import euredact

result = euredact.redact("Mijn BSN is 111222333 en IBAN NL91ABNA0417164300.")
print(result.redacted_text)
# "Mijn BSN is [NATIONAL_ID] en IBAN [BANK_ACCOUNT]."
```

### Node.js / TypeScript

```bash
npm install euredact
```

```ts
import { redact } from "euredact";

const result = redact("Mijn BSN is 123456782 en email jan@example.com", {
  countries: ["NL"],
});
console.log(result.redactedText);
// "Mijn BSN is [NATIONAL_ID] en email [EMAIL]"
```

## Features

- **31 European countries** with country-specific patterns
- **41 PII entity types:** national IDs, IBANs, phone numbers, email, VAT numbers, license plates, credit cards, BIC/SWIFT, VIN, IMEI, GPS coordinates, UUIDs, social handles, IP/IPv6, MAC addresses, secrets/API keys, and more
- **Optional [euRedact Cloud](#cloud-tier) (public beta):** `mode="cloud"` adds a fine-tuned model for the categories that have no shape to match on — person names, organisations, job titles, diagnoses
- **Checksum validation:** IBAN (mod-97), Luhn (credit cards/IMEI), and 30+ country-specific validators (Dutch BSN 11-proof, Belgian national number, French NIR, etc.)
- **Secret/API key detection:** known-prefix patterns for AWS, GitHub, Stripe, OpenAI, Slack, JWT, SendGrid + Shannon entropy-based fallback for generic secrets near context keywords
- **Context-aware:** keyword proximity checks and structural detection (JSON field names, CSV headers) for ambiguous patterns like dates of birth, and the label before a partial value (`VIN ending 4471`, `card ending 4417`)
- **Custom patterns:** register your own regex patterns for domain-specific PII, with an optional checksum or function to validate each match and words that must appear near it; list and remove them at runtime
- **Masking style:** labels (`[EMAIL]`) by default, or masked in place (`**** **** **** ****`), with the last four visible (`**** **** **** 7034`), or your own replacement function
- **Explainable detections:** every rules detection names the rule that found it (`detection.rule`)
- **Priority-aware deduplication:** validated matches (checksum, corroborated by the document's country) > custom patterns > regex-only; a failed checksum demotes same-type matches rather than deleting them, so it can never silence a detection
- **Country self-detection:** infers a document's countries from the entities that carry one — IBAN prefixes, `+CC` dialling codes, VAT prefixes, BIC, email ccTLDs — so an ambiguous value resolves without the caller naming a country. `countries` never gates what is looked for; it scores and flags
- **Referential integrity:** consistent label mapping within a session (same PII value always gets the same label)
- **Reversible tokenization:** `tokenize=True` swaps values for `EMAIL_K7Q2`-style tokens and `restore()` puts them back — for prompts that go to an LLM and come back with the tokens in them
- **Allowlist:** values that are never redacted — your own organisation's name and addresses — per call or per instance; whole domains; and regular expressions for ranges (`allow_patterns`)
- **Type filter:** `exclude_types` leaves whole types in the text; there is deliberately no include list, which would leave every type a later release adds unmasked
- **Fast:** see [Performance](#performance)
- **Zero required dependencies** in both Python and Node.js
- **Thread-safe** (Python), immutable detection objects

### Supported Countries

| Region | Countries |
|---|---|
| Western Europe | AT, BE, CH, DE, FR, LU, NL |
| Southern Europe | CY, EL, ES, IT, MT, PT |
| Northern Europe | DK, EE, FI, IS, LT, LV, NO, SE |
| Eastern Europe | BG, CZ, HR, HU, PL, RO, SI, SK |
| British Isles | IE, UK |

### Detected PII Types

`EntityType` has **41 distinct values**. The rule engine emits the 29 that have
a shape to match on:

```
NATIONAL_ID       BANK_ACCOUNT      PHONE             EMAIL
CREDIT_CARD       VAT               TAX_ID            SSN
PASSPORT          DRIVERS_LICENSE   LICENSE_PLATE     POSTAL_CODE
BIC               VIN               IMEI              SECRET
IP_ADDRESS        IPV6_ADDRESS      MAC_ADDRESS       UUID
GPS_COORDINATES   SOCIAL_HANDLE     DOB               DATE_OF_DEATH
HEALTH_INSURANCE  HEALTHCARE_PROVIDER  CHAMBER_OF_COMMERCE
RESIDENCE_PERMIT  INTERNAL_ID
```

11 are the [cloud tier](#cloud-tier)'s. The rule engine never
emits them — there is no shape to match on, which is precisely why the model
exists:

```
PERSON_NAME       ADDRESS           ORGANISATION_NAME JOB_TITLE
MEDICAL_CONDITION SENSITIVE_ATTRIBUTE  BIOMETRIC_REF  FINANCIAL_AMOUNT
QUASI_IDENTIFIER  URL               LOCATION
```

The last is `OTHER`: the cloud client's fallback for a label the service
returns and the SDK does not know. Neither layer detects anything as `OTHER`.

Three names are **legacy aliases** kept so existing code keeps working:
`IBAN` → `BANK_ACCOUNT`, `NAME` → `PERSON_NAME` and `CREDENTIAL` → `SECRET`
(the cloud model's label for prose passwords and connection-string secrets).
The alias resolves to the canonical member, so the placeholder written into
redacted text is `[BANK_ACCOUNT]`, `[PERSON_NAME]` and `[SECRET]`. `LEGACY_TYPE_ALIASES` publishes the full
mapping, which also recognises the string forms `STREET_ADDRESS` → `ADDRESS`
and `NATIONALITY_ETHNICITY` → `SENSITIVE_ATTRIBUTE`.

Each detection carries a `confidence` of `"high"` (a pattern matched and its
checksum passed), `"medium"` (the type comes from a label touching the span,
because no pattern of that type claimed it) or `"low"` (a pattern matched, its
checksum failed, and the document labels the span as that very type). Every
detection is masked regardless; filter on `confidence == "high"` if you need
only checksum-backed types.

## Cloud tier

> **Status: public beta, from 16 November 2026.** Keys are issued through the
> sign-up at euredact.dev. The service is in beta: its model and the fields it
> returns may still change, while the SDK's cloud API (functions, options,
> result fields, error classes) is covered by the 1.x promise in
> [Versioning](#versioning). The rules engine is unaffected:
> `mode="rules"` is the default and works without a key.

The rule engine catches what has a shape: IBANs, national IDs, phone numbers,
anything with a checksum. It cannot catch what does not — a person's name, an
employer, a diagnosis, a job title. euRedact Cloud, the cloud tier, runs the rules engine on
your machine, sends only the text it left behind to the euRedact inference
service, and asks a fine-tuned model *what did the rules miss?*

**What leaves your machine.** In `mode="cloud"` the SDK masks locally first and
sends only the masked text over TLS — `IBAN [BANK_ACCOUNT] belongs to Nick
Bols, tel [PHONE]` — as one `text` field, with no list of types, offsets or
original values beside it. The service answers with spans relative to that
masked text and the SDK maps them back onto your original. `tokenize` and the
allowlists are applied locally, after the response; neither changes what is
sent.

This is minimisation, not an exemption. Names, employers and diagnoses still
travel, because finding them is what the model is for, and so does anything the
rules engine missed. The service still processes personal data on your behalf.
[Python](euredact-python/README.md#what-leaves-your-machine) ·
[TypeScript](euredact-ts/README.md#what-leaves-your-machine).

The same pattern works with a model of your own: `tokenize=True`, send
`redacted_text`, then `restore()`.
[Python](euredact-python/README.md#keeping-identifiers-local) ·
[TypeScript](euredact-ts/README.md#keeping-identifiers-local).

### Python

```bash
pip install 'euredact[cloud]'
```

```python
import euredact

euredact.configure(api_key="erk_...")          # or configure() with EUREDACT_API_KEY set
result = euredact.redact(text, countries=["BE"], mode="cloud")

result.source                                   # "cloud"
```

### Node.js / TypeScript

`redact()` is synchronous and a network call cannot be, so the cloud tier has
its own entry point. With `mode: "rules"` it resolves immediately with exactly
what `redact()` returns, so a caller that may or may not use the cloud tier can
hold one code path.

```ts
import { configure, redactAsync } from "euredact";

configure({ apiKey: "erk_..." });               // or configure() with EUREDACT_API_KEY set
const result = await redactAsync(text, { countries: ["BE"], mode: "cloud" });
```

The TypeScript client uses the platform's own `fetch`, so the package stays
zero-dependency. It supports the Node.js lines still maintained, 22, 24 and 26
(`engines` is `>=22.0.0`), all of which provide one. `Account`, `Jobs` and
`Batches` also take a `fetchImpl`, for a proxy or a mock.

### It never falls back

`mode="cloud"` **raises** `NotConfiguredError` when the tier is not configured.
It does not quietly return rules-only output: a caller who believes names and
diagnoses were checked, and ships a document that only had its phone numbers
masked, is the one failure this library must not have. Options the service
cannot honour — multiple `countries`, `country_hint`, `context`/`chunk_offset`,
`referential_integrity` — raise rather than being silently dropped. `tokenize`
and `allowlist` are honoured: the SDK applies them locally, after the response,
to its own spans and the service's.

Retries carry an `Idempotency-Key`, so a retry after a timeout cannot bill
twice; `Retry-After` is obeyed; a document that outlives the service's sync
window is polled transparently. A document over the input cap (5,000 tokens) is
split at paragraph and sentence boundaries, sent in overlapping parts and merged
into one result; `chunking="off"` sends it whole, so it raises `TooLargeError`
(413). `QuotaExceededError` (429) and `CloudError` cover the rest.

**The local rules engine never touches the network.** `mode="rules"` is the
default and makes no request; both packages keep zero required
dependencies, with the Python HTTP client behind the `cloud` extra.

## Custom Patterns

Register domain-specific PII patterns at runtime:

### Python

```python
import euredact

euredact.add_custom_pattern("EMPLOYEE_ID", r"EMP-\d{6}")

result = euredact.redact("Contact EMP-123456 for details")
print(result.redacted_text)
# "Contact [EMPLOYEE_ID] for details"
```

### Node.js

```ts
import { addCustomPattern, redact } from "euredact";

addCustomPattern("EMPLOYEE_ID", "EMP-\\d{6}");

const result = redact("Contact EMP-123456 for details");
// result.redactedText === "Contact [EMPLOYEE_ID] for details"
```

Custom patterns slot into the priority-aware deduplication system between validated built-in patterns and regex-only built-in patterns.

A custom pattern can carry a `validator`, a built-in validator's name (`"luhn"`, `"iban"`, ...) or your own function of the matched text, and the engine filters its matches before overlaps are resolved: `add_custom_pattern("MEMBER_NO", r"\b\d{12}\b", validator="luhn")`, `addCustomPattern("MEMBER_NO", "\\b\\d{12}\\b", { validator: "luhn" })`. See the SDK READMEs.

## Secret / API Key Detection

Built-in detection for API keys, tokens, and passwords:

**Known prefixes** (always active, high confidence):
- AWS Access Keys (`AKIA...`)
- GitHub tokens (`ghp_`, `gho_`, `ghs_`, `github_pat_`)
- Stripe keys (`sk_live_`, `pk_live_`, `sk_test_`, `pk_test_`)
- OpenAI / Anthropic keys (`sk-`, `sk-ant-`)
- Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxs-`)
- JWT tokens (`eyJ...`)
- SendGrid keys (`SG.`)

**Entropy-based fallback** (requires context keyword):
Any 32+ character high-entropy string near keywords like `key`, `token`, `secret`, `password`, `credential`, `auth`, `bearer` (plus translations in 12 European languages) is detected via Shannon entropy validation.

## Architecture

```
Input text
    |
    v
[Normalizer] -- NFC, digits in other scripts read as ASCII (０６… as 06…)
    |
    v
[Pass 1: Pattern Matching] -- All country + shared + custom regexes
    |
    v
[Pass 2a: Validation] -- Checksum validators (mod-97, Luhn, entropy, ...)
    |                     Failed spans are recorded, per entity type
    v
[Evidence]     -- Which countries does this document belong to? From IBAN
    |              prefixes, +CC codes, VAT prefixes, BIC, email ccTLDs
    v
[Pass 2b: Suppression] -- Remove false positives (currency amounts, units,
    |                      references). Failed checksums demote same-type
    |                      matches rather than deleting them
    v
[Deduplication] -- Priority-aware, country-evidence-weighted
    |               Longer span outranks declared country
    v
[Replacement] -- Right-to-left substitution with [ENTITY_TYPE] labels
    |              or referential-integrity labels
    v
RedactResult
```

## API Reference

See the package-specific READMEs for full API documentation:

- **Python:** [`euredact-python/README.md`](euredact-python/README.md) -- `redact()`, `aredact()`, `redact_batch()`, `aredact_batch()`, `redact_iter()`, `restore()`, `add_custom_pattern()`, `available_countries()`, `configure()`
- **TypeScript:** [`euredact-ts/README.md`](euredact-ts/README.md) -- `redact()`, `redactAsync()`, `redactBatch()`, `restore()`, `addCustomPattern()`, `availableCountries()`, `configure()`

Both SDKs take `mode="rules"` (default) or `mode="cloud"` — see
[Cloud tier](#cloud-tier). In TypeScript the cloud path is `redactAsync()`,
because `redact()` is synchronous and a network call cannot be.

### `countries` scores, it does not filter

The parameter most often misread. `countries` decides how a detection is
**attributed and scored**; it does **not** decide what gets **found**. Every
country's patterns run on every document, so declaring `countries=["NL"]` does
not switch the Belgian patterns off — a Belgian national number in that document
is still detected and still masked, and is flagged `out_of_scope` instead.

A redaction library that hid a Belgian identifier because you told it the
document was Dutch would have failed at the only job it has, so scoping is a
reporting concern and masking is not. Do not use `countries` as a filter; filter
on `detection.country` or `detection.out_of_scope` after the call.

Worked example with output, plus `country_hint` and country inference:
[Python](euredact-python/README.md#what-countries-actually-controls) ·
[TypeScript](euredact-ts/README.md#what-countries-actually-controls).

### Batch and concurrency

`redact_batch()` / `redactBatch()` load the country configurations once rather
than per document. Python adds `aredact_batch(..., max_concurrency=n)` and a
lazy `redact_iter()`; TypeScript's batch is synchronous by design, because the
engine is CPU-bound and a promise would add scheduling without parallelism.
Guides: [Python](euredact-python/README.md#batch-processing-and-concurrency) ·
[TypeScript](euredact-ts/README.md#batch-processing-and-concurrency).

Every option is documented in full in the package READMEs, each of which opens
its reference with a **Which option do I need?** table:

| Option | What it does |
|---|---|
| `countries` | Scope. Flags out-of-scope detections; never gates what is looked for. |
| `country_hint` / `countryHint` | A prior only — resolves ambiguity without narrowing scope. |
| `mode` | `"rules"` (local) or `"cloud"` (adds names, organisations, job titles, diagnoses). |
| `tokenize` | Reversible `EMAIL_K7Q2` tokens plus a mapping for `restore()`. Per call. |
| `referential_integrity` / `referentialIntegrity` | Consistent `EMAIL_1` labels, persisting on the instance. |
| `allowlist` | Values never redacted, per call or per instance. Applies to cloud types too. |
| `detect_dates` / `detectDates` | Include dates of birth and death. |
| `context` + `chunk_offset` / `chunkOffset` | Share country evidence across the chunks of one document. |
| `cache` | Reuse results for identical input. Never used with `tokenize` or a `context`. |
| `max_input_length` / `maxInputLength` | Constructor ceiling on document size. |

## Performance

Measured on one core (Apple Silicon M3 Pro, CPython 3.12.13, Node 22.12) with
all 31 countries loaded, `detect_dates` on and the cache off, over two cohorts
sampled evenly from the corpus: 3,000 short records (~190 chars) and 611 real
documents (~3,450 chars), each document distinct.

**Median** per document, with the 10th–90th percentile in brackets:

| Input | Python | Python `[fast]` | Node.js |
|---|---:|---:|---:|
| Short record (~190 chars) | 1.61 ms <br><sub>1.07 – 2.42</sub> | **1.14 ms** <br><sub>0.60 – 1.96</sub> | **154 µs** <br><sub>89 – 237</sub> |
| Real document (~3,450 chars) | 18.9 ms <br><sub>15.3 – 25.5</sub> | **9.4 ms** <br><sub>6.2 – 15.8</sub> | **1.43 ms** <br><sub>1.04 – 1.96</sub> |
| Memory per country | ~50 KB | ~50 KB | ~50 KB |

**These tables were measured at 0.4.0** and have not been re-measured on that
machine since. On one Linux machine (4 cores, CPython 3.14 with `[fast]`,
Node.js 24), with the same inputs for every version (3,000 corpus records and
200 identifier-dense documents of 3,450 characters, all countries, dates on,
cache off), the CPU time per document (the median for Python, the mean for Node.js)
moved like this:

| | 0.4.0 | 0.8.0 | 1.0.0 | 1.1.0 |
|---|---:|---:|---:|---:|
| Python `[fast]`, short record | 1.00 ms | 1.03 ms | 1.55 ms | 0.90 ms |
| Python `[fast]`, dense document | 24.1 ms | 24.8 ms | 33.0 ms | 22.6 ms |
| Node.js, short record | 0.32 ms | 0.46 ms | 0.57 ms | 0.50 ms |
| Node.js, dense document | 5.1 ms | 7.5 ms | 11.2 ms | 8.5 ms |

1.0.0 was slower on identifier-dense text (rules-engine#176). In Python the RE2
prefilter had lost its digit boundaries and ran out of its default 8 MB of DFA
memory; both are fixed, and `[fast]` may now use up to 64 MB for it. In Node.js,
the context windows and one currency check that #151 and #152 made dearer are
fixed; the rest is the cost of the checks #152 added so that real values are no
longer dropped.

A spread is quoted because a single number misleads here: **cost tracks
identifier density, not length.** The real documents are all about the same
length, and on `[fast]` their 10th–90th percentile still spans 6.2–15.8 ms.
Most of the time is not in the pattern scan but in the per-candidate
cue and suppressor checks that run for every match found, so the count of
*candidates* is what you pay for.

Making `\b` catch identifiers glued to a non-ASCII letter costs something, but
only where it must — next to a digit, one lookaround is exactly equivalent to
the three-way alternation 0.3.3 applied everywhere.

`pip install euredact[fast]` adds two optional accelerators (`google-re2`,
`pyahocorasick`). Neither changes what is detected — `tests/test_scan_path_parity.py`
runs every available scan path against the plain-Python one and requires them to
agree.

The TypeScript SDK needs no such extra and offers none: V8's regex engine has
literal prefilters CPython lacks, so on the same documents it runs about 2–3×
faster than the accelerated Python path (1.8× on short records, 2.7× on dense
documents, in the table above; 6.6–7.4× in the 0.4.0 tables). Adding a native addon there would cost
bundler, edge-runtime and Deno compatibility for nothing.

### Accuracy

Full corpus, 152,300 documents and 667,268 labelled entities, measured on 1.2.0.
Span match plus type match, so a value masked under the wrong label counts as
both a miss and a false positive. The figures are the totals of
[`docs/corpus-results.json`](docs/corpus-results.json), which
`make eval RESULTS=docs/corpus-results` writes.
`euredact-python/tests/metrics.py` scores the same tree differently: overlap
matching, and a second detection of an already-matched label counts as a false
positive (767 with hints, 1,687 blind). Over its 667,129 labels it gives
precision 99.88% and recall 99.85% with hints, and 99.75% and 99.71% blind.

| | precision | recall | F1 |
|---|---:|---:|---:|
| With country hints | 99.9% | 99.8% | **99.8%** |
| Blind (no `countries` passed) | 99.8% | 99.7% | **99.7%** |

Blind detection is within 0.14 points of hinted on every measure, so on this
generated corpus the engine did not need to be told the country. False positives: 716 with hints, 1,636
blind. The whole of the blind recall gap is values masked under another type
(1,171 against 251 with hints): blind
detection hides as many values as hinted, and these count as misses here
because their type is wrong.

Dates of birth are excluded from these figures: the rules engine emits one only
with a keyword or structural cue, because bare dates are the
[cloud tier](#cloud-tier)'s job. Measured on its own, DOB recall is 100.0%
(89,805 of 89,805; every birth date in this corpus carries such a cue).

Per entity type, under the names the API returns, the figures are in
[`docs/corpus-results.md`](docs/corpus-results.md), regenerated with each
release.

## Running the checks

```bash
make check     # lint + both test suites + conformance   (what CI runs)
make verify    # check + corpus sweep + cross-SDK parity + accuracy
```

`make check` needs nothing but the repo. `make verify` also runs the checks
that need the generated corpus, which lives outside the repository — set
`EUREDACT_CORPUS` if yours is not at `../Data-Generation`.

The split matters. The corpus checks are where ranking bugs surface: a sweep of
structural properties over ~187,000 documents found a case where a shorter
validated match re-cut a longer one and left part of an IP address in the
output. The same properties over twenty documents in CI showed nothing.

| target | what it checks |
|---|---|
| `make sweep` | offsets, non-overlap, determinism, cache transparency, and that `countries` never changes which spans are found |
| `make parity` | do both SDKs mask the same characters, over whole corpora |
| `make eval` | recall and precision; `make eval RESULTS=docs/corpus-results` also writes the per-type results (`docs/corpus-results.json` / `.md`), under the API's type names, that euredact.dev publishes |
| `make bench` | latency, both runtimes |
| `make regression-corpus` | writes `euromask_regressions.json` into the corpus: layouts the generated corpus lacked |
| `make n8n` | the n8n node: typecheck, build with the core bundled, its tests, and n8n's community-package scanner (installs from npm) |
| `make n8n-e2e` | the n8n node in a real n8n (Docker image), running four workflows against a local fake gateway |

The generated corpus can miss a layout entirely, and then no corpus check can
see a regression in it: five fixes in a row (rules-engine#82, #90, #91, #93,
#94) changed nothing in its 152,300 documents. `euredact-python/tests/regression_corpus.py`
builds those layouts as corpus records, deterministically, with values that
must stay unmasked alongside the ones that must be masked. `make check` runs
them as a test; `make regression-corpus` writes them into `EUREDACT_CORPUS` so
`sweep`, `parity` (both SDKs) and `eval` cover them too. A fix for a layout the
corpus lacks adds a template there.

Run `make help` for the full list.

## Repository Structure

```
CHANGELOG.md        Both SDKs, strictly categorised (Keep a Changelog)
conformance/        Shared test vectors, run by both SDKs
euredact-python/    Python SDK (pip install euredact)
euredact-ts/        TypeScript/Node.js SDK (npm install euredact)
integrations/n8n/   n8n community node (n8n-nodes-euredact), with the core bundled
integrations/litellm/  LiteLLM proxy guardrail (litellm-euredact), on the Python SDK
```

## Integrations

| Integration | Package | Where |
|---|---|---|
| n8n | `n8n-nodes-euredact` | [`integrations/n8n`](integrations/n8n/README.md): Detect, Redact and Restore, with the rules running on the n8n instance |
| LiteLLM | `litellm-euredact` (not yet on PyPI) | [`integrations/litellm`](integrations/litellm/README.md): a proxy guardrail that redacts requests, restores replies and refuses blocked types |

Each integration sends `X-Euredact-Client` with its reserved name (see the
SDK READMEs' "Integration names") and ships from this repository.

## Versioning

From 1.0.0, euRedact follows [Semantic Versioning](https://semver.org/) for its
**public API**, defined below. Within 1.x nothing in it is removed, renamed or
changed in meaning; a deprecated name keeps working, warns, and goes no earlier
than 2.0. Adding to it (a new function, option, result field, entity type or
country) is not breaking. Both SDKs always carry the same version number.

### The public API

- **Functions, classes and options** exported from the package (`redact`,
  `EuRedact`, `restore`, `configure`, the cloud clients, …), with their names
  and option names in each SDK's spelling (`exclude_types` / `excludeTypes`).
  New options are always optional.
- **Result fields** of `RedactResult`, `Detection`, `Exemption` and the cloud
  results, with their types, including the cloud model's `Detection.score`,
  its `confidence` labels and `RedactResult.review`. What a score *means* is
  calibrated per model and may move between models; the fields do not.
- **Entity type names**: the `EntityType` values. `IBAN` and `CREDENTIAL` remain
  aliases of `BANK_ACCOUNT` and `SECRET` throughout 1.x.
- **Error classes** and their hierarchy: every cloud error is a `CloudError`.
- **Placeholder formats.** The redacted text uses exactly these, in both SDKs:

  | Output | Format | Example |
  |---|---|---|
  | default | `[TYPE]` | `[EMAIL]` |
  | `referential_integrity` | `TYPE_N`, *N* a positive integer; one value keeps its *N* on an instance until `clear()` | `EMAIL_1` |
  | `tokenize` | `TYPE_XXXX`: four characters from `BCDFGHJKLMNPQRSTVWXZ23456789`, random per call; what `restore()` reads | `EMAIL_K7Q2` |
  | `tokenize` with `token_key` (from 1.2.0) | `TYPE_` and twelve characters from the same alphabet, derived from the key, the type and the value: the same in every call and in both SDKs | `EMAIL_FCZ9BQ2F7F2H` |
  | `tokenize`, a person in cloud mode (from 1.2.0) | the person's token in either form above, then lower-case letters, one set per written form of the name: `a`, `b`, … `z`, `aa`, …; with a key, five letters derived from the form. `result.tokens` also maps the bare token. `group_names=False` turns the letters off | `PERSON_NAME_K7Q2a` |

  The two 1.2.0 rows extend the `tokenize` format: code that parses tokens
  must accept twelve characters after the type and trailing lower-case
  letters. `restore()` reads all three. A person's letters appear only when
  the cloud service numbers the people of a document (rules-engine#233).

  *TYPE* is the entity type, or a custom pattern's name. Cloud mode sends the
  service `[TYPE]` placeholders whatever the output format; that is the syntax
  the cloud model is trained on.
- **Country codes**: ISO 3166-1 alpha-2, case-insensitive, with `UK` and `EL`
  accepted for `GB` and `GR`. No supported country is dropped within 1.x;
  `available_countries()` lists them. An unknown code warns and is ignored.

Not part of it: names starting with `_` or marked `@internal`, modules the
package does not export, the order in which referential numbers are handed
out, and the cloud *service* itself, which is a public beta (the SDK's cloud
API above is covered).

### What is detected is not part of that promise

Every release masks something more, or more precisely. A new or stricter
pattern, a fix for a value left unredacted, or a span that now gets a different
type is a **detection change**. It is never treated as breaking: new detection
ships in a minor release and a leak fix in a patch release, and neither needs
2.0. Each one is listed in the changelog, with its conformance vector and, for
a minor release, the re-measured accuracy figures.

Releases follow a quarterly rhythm:

- **`1.x.0`**, at the start of February, May, August and November: new
  identifiers, countries, options and cloud features, with the accuracy figures
  measured again on the code being released. `docs/corpus-results.md` names
  the commit they were measured on: the one the release commit is built on,
  since a commit cannot name itself.
- **`1.x.y`**, whenever needed: fixes for values left unredacted (a leak) or a
  broken release, outside the quarterly cycle and as soon as they are verified.

### Supported versions

| Version | Status | Receives |
|---|---|---|
| 1.2.x | current, from 2026-12-09 | every fix |
| 1.1.x | previous minor, until 2027-03-09 | fixes for values left unredacted (`sev:leak`); then nothing |
| 1.0.x | until 2027-02-21, as announced with 1.1.0 | fixes for values left unredacted (`sev:leak`); then nothing |
| 0.x | unsupported from 1.0.0 | nothing; upgrade to 1.2 |

The latest minor release receives every fix. When the next one ships, the
previous minor receives fixes for values left unredacted (`sev:leak`) for three
more months, then nothing. Both SDKs are supported together, at the same
version.

## Changelog

[`CHANGELOG.md`](CHANGELOG.md) covers **both** SDKs in one place, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and marks any entry
that applies to only one of them. The per-package changelogs carry the reasoning
behind each change at length:
[Python](euredact-python/CHANGELOG.md) · [TypeScript](euredact-ts/CHANGELOG.md).

## License

Apache 2.0
