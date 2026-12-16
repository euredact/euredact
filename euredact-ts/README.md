# euredact

**European PII detection and redaction for Node.js / TypeScript**

---

**euRedact Core** is the open-source, zero-dependency European PII detection
and redaction SDK. It detects and redacts personal data across **31 European countries** using rule-based pattern
matching with checksum validation, context-aware false-positive suppression,
and priority-based deduplication.

## Install

```bash
npm install euredact
```

## Quick Start

```ts
import { redact } from "euredact";

const result = redact("Mijn BSN is 123456782 en email jan@example.com", {
  countries: ["NL"],
});

console.log(result.redactedText);
// "Mijn BSN is [NATIONAL_ID] en email [EMAIL]"

console.log(result.detections);
// [{ entityType: "NATIONAL_ID", text: "123456782", start: 12, end: 21, ... }, ...]
```

## Features

- **31 European countries** with country-specific patterns
- **41 PII entity types** (29 from the rules engine, 11 from
  [euRedact Cloud](#cloud-tier), and `OTHER`, the cloud client's fallback):
  national IDs, IBANs, phone numbers, email, VAT numbers, license plates, credit cards, BIC/SWIFT, VIN, IMEI, GPS coordinates,
  UUIDs, social handles, IP/IPv6, MAC addresses, secrets/API keys, and more
- **Secret/API key detection:** known-prefix patterns for AWS, GitHub, Stripe,
  OpenAI, Slack, JWT, SendGrid, plus Shannon entropy-based detection for generic
  high-entropy tokens near context keywords
- **Custom patterns:** register your own regex patterns for domain-specific PII
  types at runtime via `addCustomPattern()`, with an optional checksum or
  function to validate each match and words that must appear near it; list and
  remove them with `customPatterns()` and `removeCustomPattern()`
- **Masking style:** labels (`[EMAIL]`) by default, or masked in place
  (`**** **** **** ****`), with the last four visible (`**** **** **** 7034`),
  or your own replacement function
- **Explainable detections:** every rules detection names the rule that found
  it (`detection.rule`)
- **Reversible tokenization:** `tokenize: true` swaps values for `EMAIL_K7Q2`-style
  tokens and `restore()` puts them back — for prompts that go to an LLM and
  come back
- **Allowlist:** values that are never redacted, such as your own organisation's
  name and addresses, per call or per instance; whole domains; and regular
  expressions for ranges (`allowPatterns`)
- **Type filter:** `excludeTypes` leaves whole types in the text (there is
  deliberately no include list; see [Why there is no include list](#why-there-is-no-include-list))
- **Checksum validation:** IBAN mod-97, Luhn (credit cards/IMEI), and 30+
  country-specific validators
- **Priority-aware deduplication:** validated (checksum, corroborated by the
  document's country) > custom > regex-only
- **Country self-detection:** infers a document's countries from the entities
  that carry one, so an ambiguous value resolves without the caller naming a
  country — and `countries` never gates what is looked for
- **Context-aware:** keyword proximity checks and structural detection (JSON field
  names, CSV headers) for ambiguous patterns, and the label before a partial
  value (`VIN ending 4471`, `card ending 4417`)
- **Zero runtime dependencies**
- **ESM and CommonJS** dual-published

### Supported Countries

| Region | Countries |
|---|---|
| Western Europe | AT, BE, CH, DE, FR, LU, NL |
| Southern Europe | CY, EL, ES, IT, MT, PT |
| Northern Europe | DK, EE, FI, IS, LT, LV, NO, SE |
| Eastern Europe | BG, CZ, HR, HU, PL, RO, SI, SK |
| British Isles | IE, UK |

## API Reference

### Which option do I need?

| I want to… | Use |
|---|---|
| redact a document with no further setup | `redact(text)` — all 31 countries, `[ENTITY_TYPE]` output |
| restrict scope to the countries I operate in | `{ countries: ["NL", "BE"] }` |
| keep detection wide but resolve ambiguity | `{ countryHint: ["DE"] }` |
| send a prompt to an LLM and restore the reply | `{ tokenize: true }`, then [`restore()`](#restoretext-tokens) |
| keep relationships visible across a whole session | `{ referentialIntegrity: true }` |
| never redact my own company name or addresses | `{ allowlist: [...] }`, or `new EuRedact({ allowlist })` |
| never redact anything at my own domain | `{ allowlistDomains: ["acme.be"] }` |
| never redact a range, such as my own switchboard numbers | `{ allowPatterns: ["\\+32 2 555 \\d{4}"] }` |
| leave whole types in the text (job titles, amounts) | `{ excludeTypes: ["JOB_TITLE", "FINANCIAL_AMOUNT"] }`, or `new EuRedact({ excludeTypes })` — see [Excluding entity types](#excluding-entity-types) |
| mask only some types, for a downstream with a fixed taxonomy | exclude the others with `excludeTypes`; there is no include list, see [why](#why-there-is-no-include-list) |
| audit what the allowlist or `excludeTypes` kept in the document | `result.exempted` |
| catch person names, employers, job titles, diagnoses | `redactAsync(text, { mode: "cloud" })` — see [Cloud tier](#cloud-tier) |
| include dates of birth | `{ detectDates: true }` |
| redact a document too large for one call | `context` + `chunkOffset` — see [Chunked documents](#chunked-documents) |
| detect an identifier the engine does not know | [`addCustomPattern()`](#addcustompatternname-pattern-options) |
| check each custom match with a checksum or my own function | `addCustomPattern(..., { validator: "luhn" })` — see [Validating Matches](#validating-matches) |
| match a broad custom pattern only next to its label | `addCustomPattern(..., { context: ["claim"] })` — see [Gating on a Nearby Label](#gating-on-a-nearby-label) |
| drop or list custom patterns at runtime | `removeCustomPattern(name)`, `customPatterns()` |
| keep a value recognisable: `**** 7034` instead of `[CREDIT_CARD]` | `{ maskStyle: "partial" }` — see [Masking style](#masking-style) |
| write my own replacement for each value | `{ replacement: (d) => ... }` |
| see why something was masked | `detection.rule` — see [`Detection`](#detection) |
| isolate tenants from each other | one `new EuRedact()` each |
| free PII held in memory | `clear()` |


### Module-Level Functions

#### `redact(text, options?)`

```ts
function redact(text: string, options?: RedactOptions): RedactResult;
```

Main entry point. Detects and redacts PII in the given text.

```ts
interface RedactOptions {
  countries?: string[] | null;      // scope (see below); null = all 31
  countryHint?: string[] | null;    // a prior only; does not narrow scope
  context?: DocumentContext | null; // share evidence across chunks
  chunkOffset?: number;             // where this chunk starts
  mode?: string;                    // "rules" (default) | "cloud"
  referentialIntegrity?: boolean;   // consistent labels, EMAIL_1
  tokenize?: boolean;               // reversible tokens, EMAIL_K7Q2
  tokenKey?: string | Uint8Array;   // with tokenize: the same token in every call
  groupNames?: boolean;             // with tokenize: one id per person (default true)
  allowlist?: string[] | null;      // values never redacted
  allowlistDomains?: string[] | null; // domains never redacted (EMAIL/URL)
  allowPatterns?: string[] | null;  // regexes a detection may match whole to be kept
  excludeTypes?: string[] | null;   // entity types neither reported nor masked
  maskStyle?: "label" | "mask" | "partial" | null; // what replaces a value
  maskChar?: string | null;         // the character "mask" and "partial" write
  replacement?: ((d: Detection) => string) | null; // your own replacement
  detectDates?: boolean;            // include DOB / date of death
  cache?: boolean;                  // reuse results for identical input
  idempotencyKey?: string;          // mode: "cloud" only; see the table below
  chunking?: "auto" | "off" | ChunkingOptions; // mode: "cloud" only
}
```

**What is looked for**

| Parameter | Default | Description |
|---|---|---|
| `text` | — | Input text to scan. Longer than `maxInputLength` throws. |
| `countries` | `null` | ISO 3166-1 alpha-2 codes that define **scope**. `null` loads all 31. This never gates what is looked for: a detection attributed elsewhere is flagged `outOfScope`, never dropped. A bare string throws `TypeError`. `mode: "cloud"` needs at least one, and takes several (at most 16) for a document that spans them: the local pass and the service's rules run all of them. See [Country codes](#country-codes). |
| `countryHint` | `null` | A **prior only**. Resolves an ambiguous value without narrowing scope. See [Country Hints](#country-hints). |
| `detectDates` | `false` | Include `DOB` and `DATE_OF_DEATH`. Off by default: a bare date without keyword or structural context is deferred to the cloud tier. |

**How the output looks** — pick at most one of the first three.

| Parameter | Default | Description |
|---|---|---|
| *(none)* | — | Default: each span becomes `[ENTITY_TYPE]`. |
| `referentialIntegrity` | `false` | Consistent label per distinct value (`EMAIL_1`), persisting **on the instance** across calls. See [Referential Integrity](#referential-integrity). |
| `tokenize` | `false` | Reversible token per value (`EMAIL_K7Q2`), with the mapping in `result.tokens` for [`restore()`](#restoretext-tokens). Unique to the **call**. Cannot be combined with `referentialIntegrity`. See [Reversible tokenization](#reversible-tokenization). |
| `tokenKey` | — | With `tokenize: true`: a secret (string or `Uint8Array`, at least 16 bytes) that makes each token **derived** rather than random, the same for the same value in every call and in both SDKs. Throws without `tokenize`. See [Keyed tokens](#keyed-tokens-the-same-token-in-every-call). |
| `groupNames` | `true` | With `tokenize: true` in cloud mode: one person's names share one id, a letter per form. `false` gives each exact text its own token. Throws without `tokenize`. See [One person, one id](#one-person-one-id). |
| `maskStyle` | `"label"` | What replaces a value: `"label"` (`[EMAIL]`), `"mask"` (an identifier such as a card, account, phone or ID number in its own format with every letter and digit replaced by `maskChar`; any other value as `*****`, or `*****@***.**` for an e-mail address) or `"partial"` (as `"mask"`, showing the last four of an identifier with at least eight letters and digits). Not reversible; not with `tokenize` or `referentialIntegrity`. See [Masking style](#masking-style). |
| `maskChar` | `"*"` | The character `"mask"` and `"partial"` write. |
| `replacement` | `null` | A function of the `Detection` returning the text to write in its place; overrides `maskStyle` and disables the cache. |
| `allowlist` | `null` | Values never to redact, whole-span and case-insensitive, merged with the instance's list. Structured identifiers (IBAN, phone, VAT, …) also match across spacing and hyphenation. Applies to cloud-tier types too. See [Allowlist](#allowlist). |
| `allowlistDomains` | `null` | Domains whose addresses are never redacted, e.g. `["acme.be"]`. Applies to `EMAIL` and `URL` only, and covers subdomains. See [Allowlist](#allowlist). |
| `allowPatterns` | `null` | Regular expressions; a detection whose whole text matches one is left in the text and listed in `exempted` (`ruleKind` `"pattern"`). Merged with the instance's list. See [Allowlist](#allowlist). |
| `excludeTypes` | `null` | Entity types neither reported nor masked, e.g. `["JOB_TITLE"]`; merged with the instance's list. Unknown names throw. See [Excluding entity types](#excluding-entity-types). |

**Long documents and tiers**

| Parameter | Default | Description |
|---|---|---|
| `mode` | `"rules"` | `"rules"` runs locally and synchronously. `"cloud"` must go through [`redactAsync()`](#redactasynctext-options) — `redact()` is synchronous and a network call cannot be. See [Cloud tier](#cloud-tier). |
| `chunking` | `"auto"` | `mode: "cloud"` only: a document over the service's input cap is split, sent in parts and merged into one result. `"off"` sends it whole (an oversized one rejects with `TooLargeError`); a `ChunkingOptions` sets the part size, overlap and more. Throws in rules mode. See [Long documents in cloud mode](#long-documents-in-cloud-mode). |
| `idempotencyKey` | generated | `mode: "cloud"` only (through `redactAsync`): sent as the request's `Idempotency-Key`, so the same key returns the same job instead of running and billing the document again. Throws in rules mode. See [What the service said](#what-the-service-said-resultcloud). |
| `context` | `null` | Share country evidence across the chunks of one document. Pass the same `DocumentContext` to every chunk. Disables the cache. See [Chunked documents](#chunked-documents). |
| `chunkOffset` | `0` | Where this chunk starts in the whole document. Only rebases spans recorded in `context`; returned detections stay relative to `text`. |
| `cache` | `true` | Reuse the result for an identical input and configuration. Ignored with `tokenize: true`, which mints fresh tokens and keeps no mapping, and with a `context`. |

#### `redactAsync(text, options?)`

```ts
function redactAsync(text: string, options?: RedactOptions): Promise<RedactResult>;
```

The asynchronous entry point, and the only way to reach the [cloud
tier](#cloud-tier). With `mode: "rules"` (the default) it resolves immediately
with exactly what `redact()` returns, so a caller that may or may not use the
cloud tier can keep one code path:

```ts
const result = await redactAsync(text, { countries: ["BE"], mode: "cloud" });
```

Takes the same `RedactOptions` as `redact()`. Options the service cannot honour
throw rather than being ignored — see [Cloud tier](#cloud-tier).

#### `redactBatch(texts, options?)`

```ts
function redactBatch(texts: string[], options?: RedactOptions): RedactResult[];
```

Process multiple texts efficiently. Loads country configs once. Returns results
in the same order as the input.

#### `addCustomPattern(name, pattern, options?)`

```ts
function addCustomPattern(name: string, pattern: string, options?: CustomPatternOptions): void;

interface CustomPatternOptions {
  validator?: string | ((value: string) => boolean) | null;
  context?: string[] | null;
}
```

Register a custom regex pattern. Matches are reported with `name` as the entity
type. `options.validator`, optional, filters the matches inside the engine: a
built-in validator's name (`"luhn"`, `"iban"`, ...) or your own function.
`options.context`, optional, keeps a match only when one of its words is
nearby. See [Custom Patterns](#custom-patterns) below.

The pattern is a JavaScript regular expression, compiled with the `u` flag, and
JavaScript's `\w`, `\d` and `\b` are ASCII where Python's are Unicode:
`PAT-\w+` stops at the `ü` of `PAT-Müller` here and takes the whole name in the
Python SDK. For a pattern that behaves the same in both, spell the characters
out in a class both engines read alike, such as `[A-Za-zÀ-ÖØ-öø-ÿ0-9_]`
(Python's `re` has no `\p{…}`) (rules-engine#151).

#### `removeCustomPattern(name)` and `customPatterns()`

```ts
function removeCustomPattern(name: string): boolean;
function customPatterns(): CustomPattern[];   // { name, pattern, validator, context }
```

`removeCustomPattern` removes every custom pattern registered under `name` and
clears the result cache; it returns whether any was removed. `customPatterns`
lists what is registered, in order. A service that reloads its configuration
can drop and re-add patterns without a new instance.
#### `clear()`

```ts
function clear(): void;
```

Releases the shared instance's result cache and referential-integrity labels,
for long-running processes that must not keep PII in memory. Custom patterns
stay registered.

#### `restore(text, tokens)`

```ts
function restore(text: string, tokens: RestoreSource | Record<string, string>): string;
```

Put the original values back into text that derives from a `tokenize: true`
result — typically an LLM's reply to the tokenized prompt. Pass the result
itself (any `{ redactedText, tokens, people? }` will do): a sentence the reply
changed then gets each person's full name, and every other value comes back
exactly. Pass only `result.tokens` (as stored apart, for instance) and every
value comes back exactly, wherever it stands. See
[One person, one id](#one-person-one-id) and
[Reversible tokenization](#reversible-tokenization).

#### `availableCountries()`

```ts
function availableCountries(): string[];
```

Returns a sorted list of supported ISO country codes.

### Instance-Based API (`EuRedact` Class)

For applications that need isolated instances with separate caches and custom
pattern registrations:

```ts
import { EuRedact } from "euredact";

const instance = new EuRedact();
instance.addCustomPattern("CASE_REF", "CASE-\\d{8}");

const result = instance.redact("See CASE-20260401 for details", {
  countries: ["NL", "BE"],
});
console.log(result.redactedText);
// "See [CASE_REF] for details"
```

The `EuRedact` class exposes `redact()`, `redactAsync()`, `redactBatch()`,
`clear()`, `addCustomPattern()`, `removeCustomPattern()` and `customPatterns()`.

```ts
new EuRedact({
  maxInputLength?: number,   // default 10_485_760 (~10 MB)
  allowlist?: string[] | null,
  allowlistDomains?: string[] | null,
  allowPatterns?: string[] | null,
  excludeTypes?: string[] | null,
  maskStyle?: "label" | "mask" | "partial" | null,
  maskChar?: string | null,
  replacement?: ((d: Detection) => string) | null,
  cloudClient?: CloudTransport | null,
})
```

| Parameter | Default | Description |
|---|---|---|
| `maxInputLength` | `10_485_760` | Longest document `redact()` accepts, in characters. Above it, it throws — split the input or raise the ceiling. |
| `allowlist` | `null` | Values never to redact, for every call on this instance. Merged with the per-call `allowlist`. See [Allowlist](#allowlist). |
| `allowlistDomains` | `null` | Domains never to redact, for every call on this instance. |
| `allowPatterns` | `null` | Regular expressions; a detection whose whole text matches one is never redacted, for every call on this instance. Merged with the per-call value. |
| `excludeTypes` | `null` | Entity types never reported or masked, for every call on this instance. See [Excluding entity types](#excluding-entity-types). |
| `maskStyle`, `maskChar`, `replacement` | `null` | The default replacement for every call on this instance; a per-call value overrides each. |
| `cloudClient` | `null` | The client `mode: "cloud"` sends through, for every call on this instance. `new CloudClient(config)` gives the instance its own key and endpoint, so one process can serve several accounts without `configure()`. Any `CloudTransport` works (`redact(text, { country, idempotencyKey })` resolving to a `RedactResult`, and `groupPeople(names, { parts, groups, bases? }?)` resolving to a `Grouping`). Default: a `CloudClient` from `configure()`, per call. |

The result cache, referential-integrity labels and custom patterns are all per
instance, which is what makes one instance per tenant the right default.
`clear()` releases the cache and the label mapping.

### Everything the package exports

Anything not listed here is internal and may change in a minor release.

| Group | Exports |
|---|---|
| Redaction | `redact`, `redactAsync`, `redactBatch`, `restore`, `clear`, `availableCountries`, `EuRedact`, `DocumentContext` |
| Custom patterns | `addCustomPattern`, `removeCustomPattern`, `customPatterns`; types `CustomPattern`, `CustomPatternOptions`, `CustomValidator` |
| Types and names | `EntityType`, `DetectionSource`, `LEGACY_TYPE_ALIASES`, `canonicalType`; types `Detection`, `RedactResult`, `RedactOptions`, `Exemption`, `CountryEvidence`, `Review`, `ChunkInfo`, `ChunkingOptions` |
| BIC registry | `setBicRegistry`; type `BicRegistryProvider` — see [BIC detection](#bic-detection) |
| Cloud configuration | `configure`, `getConfig`; types `ConfigureOptions`, `CloudConfig`, `CloudRedactOptions`, `CloudInfo`, `Unlocated`, `Usage`, `UsageFactor` — see [`configure()`](#configureoptions) |
| Cloud clients | `CloudClient`, `Account`, `Jobs`, `CUSTOM_ID`; types `CloudTransport`, `ApiClientOptions`, `AccountSummary`, `ApiKey`, `Budget`, `CreditEntry`, `Credits`, `Extra`, `Job`, `KeyRevocation`, `KeyUsage`, `UsageDay` — see [Account, past jobs and the batch list](#account-past-jobs-and-the-batch-list) |
| Batches | `Batches`, `BatchError`; types `Batch`, `BatchDocument`, `BatchResults`, `BatchStore`, `BatchesOptions`, `Cipher`, `DocumentOutcome` — see [Batches](#batches) |
| Errors | `CloudError`, `NotConfiguredError`, `NotFoundError`, `InferenceFailedError`, `InsufficientCreditsError`, `QuotaExceededError`, `RateLimitedError`, `ResultExpiredError`, `TooLargeError` — see [Handling errors](#handling-errors) |

### Return Types

#### `RedactResult`

```ts
interface RedactResult {
  redactedText: string;       // The input text with PII replaced
  detections: Detection[];    // All PII spans found
  source: string;             // "rules" or "cloud"
  degraded: boolean;          // reserved: always false in 1.x

  // Country inference — see "Country-independent detection"
  inferredCountries: Array<[string, number]>; // [country, confidence], strongest first
  evidence: CountryEvidence[];                // every signal, with the span behind it
  detectionMode: string;                      // "declared" if countries was passed,
                                              // "inferred" otherwise
  tokens: Record<string, string>; // token -> original value; only with tokenize: true
  exempted: Exemption[];          // spans the allowlist or excludeTypes kept, with the rule
  cloud?: CloudInfo;              // mode: "cloud" only: job id, model, cost, unplaced
                                  // findings — see "What the service said"
  review?: Review | null;         // mode: "cloud" only: the review recommendation
                                  // — see "Confidence and review"
}
```

#### `CountryEvidence`

```ts
interface CountryEvidence {
  country: string;          // ISO code the signal points to
  source: string;           // what carried it: "ibanPrefix", "e164Prefix", "vatPrefix", "bicCountry" or "emailTld"
  logOdds: number;          // how strongly, as a log-odds weight; the weights add up per country
  span: [number, number];   // offsets in the normalised text that was scanned
}
```

One signal behind `result.inferredCountries`. See [Which country a value
belongs to](#which-country-a-value-belongs-to).

#### `Detection`

```ts
interface Detection {
  entityType: EntityType | string; // PII category (enum or custom name)
  start: number;                   // Start offset in the original text
  end: number;                     // End offset (exclusive)
  text: string;                    // The matched substring
  source: DetectionSource;         // "rules" or "cloud"
  country: string | null;          // ISO code or null for shared/custom patterns
  confidence: string | null;       // "high" | "medium" | "low" — see below; null for an unscored cloud span
  countryConfidence?: number;      // How strongly the document supports `country`,
                                   // in [0, 1]. 0 means the attribution rests on
                                   // a checksum alone.
  outOfScope?: boolean;            // Attributed outside the declared `countries`.
                                   // Flagged, never dropped.
  score?: number | null;           // Cloud spans: the calibrated score in [0, 1]
  rule?: string | null;            // Rules detections: the rule that found it; absent for cloud spans
  entity?: number;                 // Cloud PERSON_NAME spans: the person, the same number on each of their spans
}
```

**`rule`** says why a rules detection was made, in the same words in both SDKs:
the pattern's description (`"Danish license plate — AA XX XXX, spaced"`),
`"Custom pattern CASE_REF"`, or a structural detector (`"Card number behind its
label"`). It ends in `" — retyped by its label"` when a label overruled the
pattern's type, and `" — check digit failed, kept for its label"` when a label
kept a value whose checksum failed. Quote it in a false-positive report.

**`confidence`** describes how the *type* was arrived at. It never says anything
about whether the span is masked — every detection is, at every level.

| value | meaning |
|---|---|
| `"high"` | a pattern matched and, where one exists, its checksum passed |
| `"medium"` | the type comes from a label touching the span, because no pattern of that type claimed it — `Αρ. Ταυτότητας: 00892341` is a `NATIONAL_ID` although nothing can checksum it |
| `"low"` | a pattern matched, its checksum *failed*, and the document labels the span as that very type — `Rijksregisternummer: 85.03.19-284.73` is a national number with a bad check digit |
| `null` | a span the cloud model found that the service did not score (a model without calibration, an older service). None is invented: a model span is not checksum-backed *(rules-engine#108)* |

For a span the cloud model found (`source` is `cloud`), the same three labels
come from its calibrated `score` instead — see [Confidence and
review](#confidence-and-review). Filter on the source too when you need only
checksum-backed detections:

```ts
const strict = result.detections.filter(d => d.source === "rules" && d.confidence === "high");
```

A `"low"` detection is the honest description of a mistyped, OCR'd or invented
identifier: the shape and the label agree, the check digit does not. Earlier
versions dropped these, which meant a redaction library printed in full an
identifier it had recognised and rejected.

#### Confidence and review

With `mode: "cloud"`, a model that ships a calibration (gen 15 onward) scores
what it finds *(rules-engine#178)*:

- **`Detection.score`**, for each cloud span: a calibrated estimate, in [0, 1],
  that the redaction is warranted. `confidence` is its label: `"high"` at
  0.95 and above, `"medium"` at 0.80 and above, `"low"` below. Rules spans
  keep the labels above and have no score.
- **`RedactResult.review`**, for the document:

  ```ts
  interface Review {
    score: number | null;   // P(the document still holds a value the model missed)
    recommended: boolean;   // the Workspace's review setting marks it (off by default)
    basis: string | null;   // "off", "threshold", "budget" or "warming_up"
    flags: string[];        // "health", "special_category", "biometric",
                            // "identifiers", "financial": kinds of data redacted
    uncertain: Detection[]; // the cloud spans labelled "low"
  }
  ```

`review` is `null` (and spans have no `score`) for a model without
calibration or an older service, and absent for a rules-only result. `flags`
covers every type redacted in the result, including the ones the local rules
masked before the call, which the service saw only as placeholders. The same
fields come back from `Jobs` and `Batches`; spans in `review.uncertain` are in
the same offsets as `detections`.

**A score is a review aid, never a reason to unmask.** It covers what the
model found, not what it missed, and it is calibrated on euRedact's synthetic
corpus, which is denser in hard personal data than most real text. Use
`review` to route documents to a person; do not drop a redaction because its
score is low.
#### `EntityType`

String enum with all supported PII categories:

```
BANK_ACCOUNT      BIC               CREDIT_CARD       PHONE
EMAIL             DOB               DATE_OF_DEATH     NATIONAL_ID
SSN               TAX_ID            PASSPORT          DRIVERS_LICENSE
RESIDENCE_PERMIT  LICENSE_PLATE     VIN               VAT
POSTAL_CODE       IP_ADDRESS        IPV6_ADDRESS      MAC_ADDRESS
HEALTH_INSURANCE  HEALTHCARE_PROVIDER  CHAMBER_OF_COMMERCE  IMEI
GPS_COORDINATES   UUID              SOCIAL_HANDLE     SECRET
INTERNAL_ID

Cloud tier only — the rule engine never emits these, because there is no shape
to match on. That is precisely why the model exists:

PERSON_NAME       ADDRESS           ORGANISATION_NAME JOB_TITLE
MEDICAL_CONDITION SENSITIVE_ATTRIBUTE  BIOMETRIC_REF  FINANCIAL_AMOUNT
QUASI_IDENTIFIER  URL               LOCATION

OTHER: the cloud client's fallback for a label the service returns and the
SDK does not know. Neither layer detects anything as OTHER.
```

`SECRET` is the one type for credentials, whichever layer finds them: the rules
engine's shaped keys and tokens, and the cloud model's prose passwords and
connection-string secrets, which the service labels `CREDENTIAL`. The SDK
reports those as `SECRET`, and `CREDENTIAL` remains only as a legacy alias of
it (rules-engine#111).

`INTERNAL_ID` — an employee, badge or customer number tied to a person — is
emitted **only** when an explicit label names it (`medarbejdernummer:`,
`Personalnummer:`, `Employee No:`, `Betriebsstättennr.`, `Badge`). There is no
pattern for one, because there is no shape for one: without the label, a digit
run is not distinguishable from any other. The type exists so that a labelled
employee number is filed correctly instead of being claimed by the phone
pattern.

### What a label in front of a value decides

A label touching the left edge of a value decides what that value is called.
The label may be the abbreviation or the word it abbreviates — `BSN:` and
`Burgerservicenummer:` both reach `NATIONAL_ID` — and it may be the official
name in the document's own language:

| label | type |
|---|---|
| `Companies House Registration:`, `Company Registration Number:` | `CHAMBER_OF_COMMERCE` |
| `Sozialversicherungsnummer:` | `SSN` |
| `Passport No.:`, `Paspoortnummer:` | `PASSPORT` |
| `AGB-code:`, `LANR`, `GMC Number:` | `HEALTHCARE_PROVIDER` |
| `Medical Card No.:` | `HEALTH_INSURANCE` |
| `sort code`, `account number` | `BANK_ACCOUNT` |
| `TAN-activatiecode`, `activation code` | `SECRET` |

A label can also *rule a type out*. A four-digit run is not a postal code when
a founding or payment participle introduces it (`Opgericht in 2016`,
`Fondée en 2017`) or when it sits in a telephone parenthetical (`(toest. 3841)`,
`(ext. 2219)`). Postal codes that merely look like years are unaffected —
Antwerp's `2018` in `Lange Nieuwstraat 12, rustige ligging in 2018` is still a
`POSTAL_CODE`: the street is its evidence.

A label never moves a span; it only decides the label. Which characters are
masked is unchanged either way.

For custom patterns, `entityType` is a plain string (e.g. `"EMPLOYEE_ID"`).

## Batch processing and concurrency

`redactBatch` loads the country configurations once instead of per document,
which is the whole reason to prefer it to a loop:

```ts
import { redactBatch } from "euredact";

const docs = ["Mijn BSN is 111222333.", "IBAN NL91ABNA0417164300."];

redactBatch(docs, { countries: ["NL"] }).map((r) => r.redactedText);
// [ 'Mijn BSN is [NATIONAL_ID].', 'IBAN [BANK_ACCOUNT].' ]
```

`redactBatch` is **synchronous**, and deliberately so: the rules engine is
CPU-bound, so wrapping it in a promise would add scheduling without adding
parallelism. There is no `redactBatchAsync`. Where the Python SDK offers
`aredact_batch(..., max_concurrency=n)` — it can offload to a thread pool —
this SDK has one thread, so the honest equivalent is either `redactBatch` on the
main thread or real workers:

```ts
// Keep the event loop responsive across a large batch.
import { redactBatch } from "euredact";

async function* redactInChunks(docs: string[], size = 200) {
  for (let i = 0; i < docs.length; i += size) {
    yield redactBatch(docs.slice(i, i + size), { countries: ["NL"] });
    await new Promise((resolve) => setImmediate(resolve));
  }
}
```

For genuine parallelism use `node:worker_threads` and give each worker its own
`EuRedact`; for true throughput at scale that is the only thing that helps,
because the cost is regex matching rather than waiting.

`redactAsync` is for the **cloud tier**, not for parallelism — it exists because
a network call cannot be synchronous. With `mode: "rules"` it resolves
immediately with exactly what `redact()` returns. Cloud calls *are* I/O, so
those parallelise properly:

```ts
import { redactAsync } from "euredact";

const results = await Promise.all(
  docs.map((d) => redactAsync(d, { countries: ["BE"], mode: "cloud" })),
);
```

Bound that yourself if the batch is large. The service's rate limit answers
`429`, which the client retries, honouring `Retry-After`, before throwing
`RateLimitedError`. A `429` for the daily quota throws `QuotaExceededError`
at once: it will not clear before the day does. A `402` throws
`InsufficientCreditsError` at once, for the same reason.

### Reuse one instance

The module-level functions share a single hidden instance, which is usually what
you want. Construct your own when the configuration must be per-tenant: custom
patterns, an allowlist and the result cache all live on the instance.

```ts
import { EuRedact } from "euredact";

const engine = new EuRedact({ allowlist: ["ACME Corporation"] });
engine.addCustomPattern("CASE_REF", String.raw`CASE-\d{8}`);

engine.redactBatch(
  ["ACME Corporation, ref CASE-20260401, BSN 111222333."],
  { countries: ["NL"] },
)[0].redactedText;
// 'ACME Corporation, ref [CASE_REF], BSN [NATIONAL_ID].'
```

### Tokens and referential labels do not span a batch

`tokenize: true` mints tokens **per call**, so item 3 of a batch does not share a
token with item 1 even for the same value. If two documents must agree on a
label, redact them as one text, or use `referentialIntegrity: true`, whose
`TYPE_n` numbering is per instance rather than per call.

## Cloud tier

> **Status: public beta, from 16 November 2026.** Keys are issued through the
> sign-up at euredact.dev. The service is in beta: its model and the fields it
> returns may still change, while the SDK's cloud API (functions, options,
> result fields, error classes) is covered by the 1.x promise in
> [Versioning](https://github.com/euredact/euredact#versioning). The rules engine is unaffected:
> `mode: "rules"` is the default and works without a key.

The rule engine catches what has a shape: IBANs, national IDs, phone numbers,
anything with a checksum. It cannot catch what does not — a person's name, an
employer, a diagnosis, a job title. euRedact Cloud, the cloud tier, adds a fine-tuned model
asked only *what did the rules miss?*

```ts
import { configure, redactAsync } from "euredact";

configure({ apiKey: "erk_..." });               // or configure() with EUREDACT_API_KEY set
const result = await redactAsync(text, { countries: ["BE"], mode: "cloud" });

result.source;                                   // "cloud"
result.detections.map(d => [d.entityType, d.text]);
// [["PERSON_NAME", "Bas Verhoeven"], ["PHONE", "+32 ..."]]
```

The endpoint defaults to `https://api.euredact.dev`; `baseUrl` (or
`EUREDACT_BASE_URL`) overrides it. It must be `https://`: plain `http://` is
refused except to `localhost`, `127.0.0.1` or `::1`, so the key and the text
never travel unencrypted.

**`redact()` is synchronous and cannot serve the cloud tier**, so
`redact(text, { mode: "cloud" })` throws and names `redactAsync`. It never
falls back to rules-only output: a caller who believes names and diagnoses were
checked, and ships a document that only had its phone numbers masked, is the
one failure this library must not have.

`redactAsync` with `mode: "rules"` resolves immediately with exactly what
`redact()` returns, so a caller that may or may not use the cloud tier can hold
one code path.

Retries carry an `Idempotency-Key`, so a retry after a timeout cannot bill
twice. `Retry-After` is obeyed. A document that outlives the service's sync
window is polled transparently. A document over the input cap is split and
sent in parts by `redactAsync()` ([below](#long-documents-in-cloud-mode)); the
client itself never splits, and rejects oversized input with `TooLargeError`
(413).

### Long documents in cloud mode

The service refuses a request over 5,000 tokens. In `mode: "cloud"` the SDK
splits a longer document itself (`chunking: "auto"`, the default), sends the
parts and returns one result over the whole text, so a 40-page document takes
the same single call as a one-page letter.

- **What is split is the masked text.** The local rules pass runs over the
  whole document first; a cut never falls inside a placeholder, and only masked
  text is sent, as for a short document.
- **Where it cuts.** Parts of at most 12,000 characters, cut at a blank line,
  else a line break, a sentence end or a space. Each part repeats the last 300
  characters of the one before, so a name near a cut is read whole by one of
  them; a span found twice in the overlap is reported once. Both SDKs cut at the
  same places (`conformance/cloud_chunking.json`).
- **Cost.** Each part is a request: the overlap is billed in both parts, and
  each part carries the per-request instructions. `result.cloud.usage` is the
  sum, and `result.cloud.chunks` lists the parts (original offsets, job id,
  tokens); `result.cloud.jobId` is `null` when the document was split.
- **Fail closed.** If any part fails, the call rejects and returns nothing. The
  error's `chunksCompleted` says how many parts were answered (and billed)
  before it. A part the service still refuses with 413 is halved and resent.
- **Retries.** With an `idempotencyKey`, each part's key is derived from it
  (`key:index:hash`), so retrying the whole call bills no completed part twice.
- **A value found in one part is masked in all of them**: the same text
  elsewhere in the document is masked too (`propagate`, on by default). A
  surname alone, where another part had the full name, is not.
- **Review.** `result.review` covers the document: `recommended` if any part
  was, the flags combined, and the score the chance that some part still holds
  a miss, `1 - prod(1 - score)`.

```ts
const result = await redactAsync(text, { countries: ["NL"], mode: "cloud", chunking: {
  maxChars: 12_000,          // longest part, in characters (code points)
  overlapChars: 300,         // repeated from the part before; 0 for none
  splitter: undefined,       // (text) => cut positions: pages, sections, messages
  concurrency: 1,            // parts in flight; a free plan queues further requests
  maxChunks: undefined,      // refuse a longer document before anything is sent
  propagate: true,
  onChunk: undefined,        // called with a ChunkInfo after each part, for progress
} });
```

`chunking: "off"` sends every document whole, as before: an oversized one rejects with
`TooLargeError` and nothing is billed. Splitting has a cost in quality as well
as money. The model reads each part without the others, so a part that only
says "she" or a surname has less to go on than the whole letter; how much that
costs has not been measured yet. Cut at your document's real boundaries with
`splitter` where it has them.

`countries` takes one country, several (at most 16, rules-engine#209), or none.
With none, the local pass runs every country's patterns, as local mode does,
and the request carries the countries it inferred from the original text,
strongest first, at most 16: the masked text leaves the service little to
infer from. If it inferred none, the request carries no country and the
service infers its own (rules-engine#279). Inferred countries go with
`"countries_inferred": true`, so the service records them as inferred, not
declared; a `cloudClient` transport that ignores `countriesInferred` sends the countries
without the flag. A country you give always wins.
The result's `inferredCountries` is the SDK's own inference, or the service's when the SDK's
pass found nothing and so sent no country. `CloudClient.redact(text)`, which has
no local pass, sends no country when given none; its result carries the
service's `inferredCountries`, `[code, score]` pairs strongest first.

Options the service cannot honour reject rather than being ignored:
`countryHint`, `context`/`chunkOffset` and `referentialIntegrity`.
`tokenize`, `allowlist` and `allowlistDomains` are honoured: the SDK applies
them locally, after the response, to its own spans and the service's.

`CloudClient` is the transport underneath. It sends exactly the text it is
given and returns spans relative to it: the local masking happens in
`redactAsync()`, not in the client. Use it directly only with text you have
already masked.

The package stays **zero-dependency** — the client uses the platform's own
`fetch`, which every supported Node.js line (22, 24 and 26; `engines` is
`>=22.0.0`) provides. `Account`, `Jobs` and `Batches` also take a `fetchImpl`
of their own.

### What leaves your machine

Be precise about this, because it is the question a security review asks first.

In `mode: "cloud"` the rules engine runs **on your machine first**, and only
the text it leaves behind is sent to the service over TLS. Every value it finds
is already a `[TYPE]` placeholder by the time the request is built:

```
your text      IBAN NL91 ABNA 0417 1643 00 belongs to Nick Bols, tel +31 6 12345678
                 │  rules engine, on your machine
what is sent   IBAN [BANK_ACCOUNT] belongs to Nick Bols, tel [PHONE]
                 │  TLS ──▶ service (model) ──▶ spans relative to the masked text
what you get   IBAN [BANK_ACCOUNT] belongs to [PERSON_NAME], tel [PHONE]
```

The request body is that one `text` field plus the country. No list of types,
no offsets and no original values travel beside it. The service answers with
spans that index the masked text, and the SDK maps them back onto your
original, so `detections` always index the document you passed in. Service offsets count
code points and JavaScript slices UTF-16 units; the client converts.

**This is minimisation, not an exemption.** Three things still leave:

- what the model is there to find — names, employers, job titles, diagnoses;
- for a document sent in parts with tokens on, the person names the model
  found, once more as a list with each part's person numbers and names, so they can be
  numbered over the whole document ([One person, one id](#one-person-one-id));
- anything the rules engine missed, such as an identifier in a format it does
  not know;
- the surrounding prose.

So the service still processes personal data on your behalf, and a DPIA should
say so. What it no longer receives is every IBAN, national ID, phone number and
email address the local engine could place.

Three things behave differently here than in rules mode:

- `detectDates` has no effect. The local pass always runs with dates on,
  because that is the rules output the model was trained against. It can only
  cause more to be masked, never less.
- `tokenize` and the allowlists are applied locally, after the response, and do
  not change what is sent: placeholders on the wire are always `[TYPE]`, and an
  allowlisted value is masked in the request and put back in your result.
- [Custom patterns](#custom-patterns) run in the local pass, so a value only
  you know how to recognise is masked before the request too.

Every span the service returns is checked against the text that was sent. One
that does not match raises `CloudError` rather than being placed by guesswork.

### Keeping identifiers local

`mode: "cloud"` does this for you with our model. The same pattern works with
any other model — your own, or a general-purpose LLM — and that is what
`tokenize` is for:

```ts
import { redact, restore } from "euredact";

const prompt = "Stuur een mail naar Bas Verhoeven (bas@example.nl) over NL91ABNA0417164300.";

// 1. Mask locally. Nothing has left the process.
const local = redact(prompt, { countries: ["NL"], tokenize: true });
local.redactedText;
// 'Stuur een mail naar Bas Verhoeven (EMAIL_S5SH) over BANK_ACCOUNT_5XXR.'
local.tokens;
// { BANK_ACCOUNT_5XXR: 'NL91ABNA0417164300', EMAIL_S5SH: 'bas@example.nl' }

// 2. Send only the masked text to any model, ours or someone else's.
const answer = await callYourModel(local.redactedText);

// 3. Put the real values back locally.
restore(answer, local.tokens);
```

The token suffixes are random per call, so yours will differ.

**Read that output carefully: `Bas Verhoeven` is still there.** That is the whole
trade-off and it is why the cloud tier exists. The local engine masks what has a
shape — the e-mail address and the IBAN — and cannot mask a name, an employer or a
diagnosis, because it cannot find them. So this pattern keeps every identifier
the engine detects inside your process and sends the prose, names included.
`mode: "cloud"` sends that same masked prose to a model trained to find the
names in it.

Either way the prose leaves. If names must not leave your infrastructure
either, no hosted model can help; run one yourself against
`local.redactedText`.


### What the service said: `result.cloud`

A cloud result carries `cloud`, what the service reported beside the spans;
it is absent on a rules-only result.

```ts
const result = await redactAsync(text, {
  countries: ["BE"], mode: "cloud", idempotencyKey: "invoice-2291-v1",
});
result.cloud?.jobId;         // support, Jobs.retrieve, replays
result.cloud?.modelVersion;  // the model that answered; null when only rules ran
for (const item of result.cloud?.unlocated ?? []) console.log(item.entityType, item.text);
const usage = result.cloud?.usage;
if (usage) {
  const { tokens, billingRate, credits, factors } = usage;
  for (const f of factors) console.log(f.code, f.types ?? "", f.detail);
}
```

- **`idempotencyKey`** is sent as the request's `Idempotency-Key`: the same key
  returns the same job instead of running and billing the document again. One
  is generated per call when omitted. It applies to `mode: "cloud"` only.
- **`usage`** is the total the request was charged and the reasons for it, never
  a cost per step. `credits` is `round(tokens × billingRate)`, the formula the
  service debits by. The factor codes are `rules_only`, `document_length`,
  `instructions`, `dense_document`, `special_category_check` (with the `types`
  that triggered it), `long_document` and `batch_rate`; a code added later
  still arrives, as its string. Absent when the service does not report it or
  reported it malformed: a cost report never fails a redaction.
- **`unlocated`** lists what the model found but could not match to a position
  in the text it was sent. Nothing was masked for these.
- **Batch documents** carry `modelVersion` and `unlocated`; no `jobId` or
  `usage`, which belong to the batch (`batch.tokens`, `batch.creditsCharged`,
  `batch.billingRate`).

All four types are exported from `euredact`:

```ts
interface CloudInfo {
  jobId: string | null;          // null for a batch document
  modelVersion: string | null;   // null when only rules ran
  usage?: Usage;                 // absent from older services, batch documents, or a malformed block
  unlocated: Unlocated[];
}

interface Unlocated {
  text: string;                  // what the model reported
  entityType: EntityType | string; // e.g. "PERSON_NAME"; unknown types stay strings
}

interface Usage {
  tokens: number;                // every model call the document triggered
  billingRate: number;           // 1, or e.g. 0.75 for a batch
  credits: number;               // round(tokens * billingRate): what was debited
  factors: UsageFactor[];
}

interface UsageFactor {
  code: string;                  // see the list above; new codes arrive as strings
  detail: string;                // one sentence from the service ("" if none)
  types?: string[];              // special_category_check only
}
```

**Retrying safely.** Pass your own `idempotencyKey` when your code may send the
same document twice: after a timeout of your own, from a retried queue message
or a restarted worker. Derive it from something stable (an invoice number plus
a version), not from a random value per attempt. A replay returns the same
`result.cloud.jobId` and is not billed again.

### Account, past jobs and the batch list

Everything an API key may do on the service is reachable from the SDK. What
needs a signed-in person (logging in, minting keys, settings, members, terms)
is not, because a key cannot do it. Every call returns a `Promise`.

| Call | Service endpoint | Resolves to |
|---|---|---|
| `new Account().summary()` | `GET /v1/account` | `AccountSummary` |
| `new Account().credits()` | `GET /v1/account/credits` | `Credits`, with `budget` and `extra` (see below) |
| `new Account().creditHistory(limit = 50)` | `GET /v1/account/credits/history` | `CreditEntry[]`, newest first; `limit` 1–500 |
| `new Account().usage(days = 30)` | `GET /v1/account/usage` | `UsageDay[]` |
| `new Account().usageByKey(days = 30)` | `GET /v1/account/usage/by-key` | `KeyUsage[]` |
| `new Account().keys()` | `GET /v1/account/keys` | `ApiKey[]` |
| `new Account().revokeKey(keyId)` | `POST /v1/account/keys/{id}/revoke` | `KeyRevocation` |
| `new Jobs().retrieve(jobId)` | `GET /v1/jobs/{id}` | `Job` |
| `new Batches().list(limit = 20)` | `GET /v1/batches` | `Batch[]`, newest first; `limit` 1–100 |

`Credits.balance` is what is left in all: this period's Budget
(`credits.budget`: `granted`, `remaining`, `expiresAt`) plus prepaid extra
volume (`credits.extra`: `remaining`, `nextExpiry`, `expiringNext`). A call
uses the Budget first, then extra volume; Budget left at `expiresAt` lapses.
"How much is left this month" is `credits.budget.remaining`. Either breakdown
is `null` when the service sends none — an account without a Budget, or an
older service — and `raw` keeps the whole answer.

```ts
import { Account, Batches, Jobs } from "euredact";

const account = new Account();
const summary = await account.summary();
if (summary.quotaRemaining !== null && summary.quotaRemaining < 100) {
  console.log(`${summary.quotaRemaining} documents left today`);
}
const credits = await account.credits();
if (credits.budget) {        // this period's Budget, used first
  console.log(`${credits.budget.remaining} left this period, until ${credits.budget.expiresAt}`);
}
if (credits.extra) {         // prepaid extra volume, used after the Budget
  console.log(`${credits.extra.remaining} extra, ${credits.extra.expiringNext} expiring ${credits.extra.nextExpiry}`);
}
for (const day of await account.usage(7)) console.log(day.day, day.documents, day.tokens);
for (const key of await account.keys()) console.log(key.id, key.name, key.active, key.lastUsedAt);

const job = await new Jobs().retrieve("job-7f3a…");
if (job.result) console.log(job.result.redactedText);

for (const batch of await new Batches().list(20)) {
  console.log(batch.id, batch.status, batch.documents, batch.creditsCharged);
}
```

#### Creating the clients

`Account` and `Jobs` read the configuration `configure()` set. Setting
`EUREDACT_API_KEY` is not enough on its own: `configure()` reads it, so call it
once. Both take two optional arguments:
`new Account(config?, { fetchImpl? })`. `config` is a `CloudConfig` of its own,
for a second key or another endpoint: a plain object with `apiKey`, `baseUrl`,
`timeoutMs`, `pollTimeoutMs`, `maxRetries` and `headers`, checked for an
`https://` base URL like `configure()` does; `fetchImpl` replaces the platform `fetch`,
for a proxy or a mock in your tests. (`Batches` takes the same two inside its
options object: `new Batches({ config, fetchImpl })`.) There is nothing to close.
They need a global `fetch`: Node.js 22+, or a browser, or pass `fetchImpl`.

#### What each call resolves to

Each value has `raw`, the service's JSON as received, so a field the SDK does
not type yet is still reachable; every field is `null` when the service left
it out or sent the wrong type, rather than the call failing.

```ts
interface AccountSummary {
  tenantId: string | null; tenantName: string | null; active: boolean | null;
  memberSince: string | null;        // ISO date
  role: string | null;
  retentionMode: string | null;      // "ttl", or "none": text discarded on delivery
  payloadTtlHours: number | null;    // 0 under "none"
  documentsToday: number | null; documentsThisMonth: number | null;
  tokensThisMonth: number | null; failures24h: number | null;
  dailyQuota: number | null;         // null: no daily quota on this account
  quotaRemaining: number | null;
  activeKeys: number | null;
  batchesAvailable: boolean | null;  // batches need retention ("ttl")
  raw: Record<string, unknown>;
}
interface Credits { balance: number | null; granted: number | null; spent: number | null;
                    unit: string | null /* "tokens" */;
                    budget: Budget | null /* null: no Budget, or an older service */;
                    extra: Extra | null; raw: Record<string, unknown> }
interface Budget {                   // this period's, used first
  granted: number | null; remaining: number | null;
  expiresAt: string | null;          // ISO 8601; what is left lapses then
}
interface Extra {                    // prepaid extra volume, used after the Budget
  remaining: number | null; nextExpiry: string | null; expiringNext: number | null;
}
interface CreditEntry {              // rolled up per minute, reason and direction
  at: string | null; delta: number | null /* negative for a debit */;
  reason: string | null; count: number | null; jobId: string | null; sourceRef: string | null;
  raw: Record<string, unknown>;
}
interface UsageDay { day: string | null; documents: number | null; tokens: number | null;
                     failures: number | null; rulesOnly: number | null; raw: Record<string, unknown> }
interface KeyUsage {                 // the busiest keys one by one; the rest in one entry, keyId null
  keyId: number | null; name: string | null;
  documents: number | null; tokens: number | null; failures: number | null;
  series: UsageDay[]; raw: Record<string, unknown>;
}
interface ApiKey {                   // never the secret: shown once, when minted
  id: number | null; name: string | null; createdBy: string | null;
  createdAt: string | null; lastUsedAt: string | null; revokedAt: string | null;
  active: boolean | null; raw: Record<string, unknown>;
}
interface KeyRevocation {
  id: number | null; keysRemaining: number | null;
  lockedOut: boolean | null;         // true: no active key left; mint one in the console
  selfRevoked: boolean | null;       // true: you revoked the key this client uses
  raw: Record<string, unknown>;
}
interface Job {
  jobId: string;
  status: string;                    // "queued", "running" or "succeeded"
  createdAt: string | null;
  result: RedactResult | null;       // set once succeeded
  raw: Record<string, unknown>;
}
```

`Batch` gained four fields beside `id`, `status`, `counts` and the timestamps:
`documents`, `tokens` (`{ prompt, completion }`), `creditsCharged` and
`billingRate` (e.g. `0.75`).

#### Retrieving a job

`redactAsync(text, { mode: "cloud" })` already waits for its job, polling past
the service's synchronous window, so most code never needs `Jobs`. It is for
support and audits (look up `result.cloud.jobId` later) and for a job the
client gave up polling on (`pollTimeoutMs`), which may still finish.

A failed or rejected job throws (`CloudError` with status 502, `TooLargeError`)
rather than resolving with a status. The result is over the text the service
received: under `mode: "cloud"` that is the locally masked text, so its offsets
and `redactedText` are not your original's. Results are kept for the account's
retention period (`AccountSummary.payloadTtlHours`), and not at all under
`retentionMode === "none"`; after that, `ResultExpiredError`.

#### Revoking a key

`revokeKey` is the one write an API key may make, for a key that leaked. It is
sent once and never retried. Revoking the key the client itself uses succeeds
and reports `selfRevoked: true`; every later call with it fails with status
401. When `lockedOut` is `true`, no active key is left and only a person in the
console can mint one.

#### Handling errors

All errors extend `CloudError`, which carries `status` (the HTTP status, or
`undefined` for a network failure) and `detail` (the service's JSON detail).
Test the specific ones first: `RateLimitedError` extends `QuotaExceededError`.

```ts
import {
  CloudError, InsufficientCreditsError, QuotaExceededError, RateLimitedError, TooLargeError,
  redactAsync,
} from "euredact";

try {
  const result = await redactAsync(text, {
    countries: ["BE"], mode: "cloud", idempotencyKey: `invoice-${invoice.id}-v${invoice.version}`,
  });
} catch (err) {
  if (err instanceof RateLimitedError) {
    // rate limit still hit after every retry: back off, then retry with the same key
  } else if (err instanceof QuotaExceededError) {
    // daily quota used up (err.detail.used, err.detail.limit): wait for tomorrow
  } else if (err instanceof InsufficientCreditsError) {
    // Budget and extra volume spent: err.balance left, err.required needed,
    // err.shortfall to top up. Wait for the next period, or top up
  } else if (err instanceof TooLargeError) {
    // over the input cap with chunking: "off", or a part that cannot be split further
  } else if (err instanceof CloudError) {
    // anything else; err.status says what
  } else {
    throw err;
  }
}
```

| Error | Status | When | Retried by the SDK |
|---|---|---|---|
| `NotConfiguredError` | — | no API key configured, or no global `fetch` | no |
| `CloudError` | 401 | the key is wrong or revoked | no |
| `InsufficientCreditsError` | 402 | the Budget and extra volume are spent; `balance`, `required`, `shortfall`, `promptTokens` and `maxResponseTokens` say by how much | **no**: it will not clear before the next period or a top-up |
| `CloudError` | 403 | the service refused the call. Account calls are accepted with an API key while the service does not require a browser `Origin`; if that changes they answer 403 | no |
| `CloudError` | 403 | `Batches.create` on a workspace without retention: `detail.code === "retention_required"` (see [Batches](#batches)) | no |
| `NotFoundError` | 404 | no such job, batch or key — or another account's; also every batch call, `list()` included, while batches are not enabled on the service (`batches_not_enabled`) | no |
| `CloudError` | 409 | `revokeKey` on a key already revoked | no |
| `ResultExpiredError` | 410 | the job's result is past retention | no |
| `TooLargeError` | 413 | the document is over the input cap and `chunking: "off"` (with chunking on, a refused part is halved and resent); also a rejected job | no |
| `QuotaExceededError` | 429 | the daily document quota is used up | **no**: it will not clear before the day does |
| `RateLimitedError` | 429 | the edge's rate limit, still hit after every retry | yes, `maxRetries` times with backoff |
| `InferenceFailedError` | 502 | the job ran and failed (the service answers `"inference failed"`), whether on the request or while the SDK polls; `jobId` and `reason` say which and why | **no**: asking again returns the same failed job, so it is thrown at once instead of after `pollTimeoutMs` |
| `CloudError` | 5xx, `undefined` | the service or the network failed | yes for reads and `redactAsync`; never for `revokeKey` |

`NotFoundError`, `ResultExpiredError` and `RateLimitedError` are exported from
`euredact` alongside the others.

**Availability:** like the rest of the cloud tier, these calls are in public
beta: the service may add fields to its answers, and the SDK's API for them is
covered by the 1.x promise. The batch
calls, `list()` included, answer `NotFoundError` until batches are enabled on
the service (see [Batches](#batches)).

### `configure(options?)`

```ts
function configure(options?: {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;       // default 90_000
  pollTimeoutMs?: number;   // default 900_000
  maxRetries?: number;      // default 3
  headers?: Record<string, string>;
  client?: string;          // the integration and its version, e.g. "n8n/0.1.0"
}): CloudConfig;

function getConfig(): CloudConfig | null;   // the active configuration; never throws
```

| Option | Default | Environment variable | Description |
|---|---|---|---|
| `apiKey` | — | `EUREDACT_API_KEY` | Your API key. Required; `configure()` throws without one. The variable is read by `configure()`, not by the cloud calls. |
| `baseUrl` | `https://api.euredact.dev` | `EUREDACT_BASE_URL` | Service endpoint. Must be `https://`; plain `http://` is refused except to `localhost`, `127.0.0.1` or `::1`, so the key and the text never travel unencrypted. |
| `timeoutMs` | `90000` | — | Per-request timeout. |
| `pollTimeoutMs` | `900000` | — | Ceiling for polling a document that outlives the synchronous window. |
| `maxRetries` | `3` | — | Retries for `5xx`, timeouts and the edge's rate-limit `429`. Each carries an `Idempotency-Key`, so a retry after a timeout cannot bill twice, and `Retry-After` is obeyed. A `429` for the daily quota is not retried: it throws `QuotaExceededError` at once, and a `402` throws `InsufficientCreditsError` at once. |
| `headers` | `{}` | — | Extra headers sent with every request. |
| `client` | — | `EUREDACT_CLIENT` | The integration making the calls and its own version: `"n8n/0.1.0"`. Sent as the `X-Euredact-Client` header on every request, so usage can be told apart by integration. The name is up to 32 lowercase letters, digits and hyphens; the version after `/` up to 32 letters, digits and `.+-`; anything else throws. Set it in an integration built on euredact; an application calling euredact directly leaves it out. See [Integration names](#integration-names). |

Every request also carries `X-Euredact-SDK: euredact-js/1.2.0`, the SDK and its version, whether or not `client` is set. The service uses it to tell SDK versions apart; it carries nothing about you or your documents.

#### Integration names

`client` takes any name that fits the rule; there is no fixed list, so a new
integration, or a vendor embedding euredact, needs no SDK release to send its
own name. The name says which integration; the SDK and its version travel
separately in `X-Euredact-SDK`, so the name does not repeat them.

These names are reserved for euredact's own packages and surfaces:

| Name | Used by |
|---|---|
| `n8n` | the n8n community node |
| `langchain` | the LangChain middleware |
| `haystack` | the Haystack components |
| `presidio` | the Presidio recognizer plug-in |
| `litellm` | the LiteLLM guardrail |
| `vercel-ai` | the Vercel AI SDK middleware |
| `llamaindex` | the LlamaIndex postprocessor |
| `langfuse` | the Langfuse mask function |
| `sentry` | the Sentry `before_send` hook |
| `console` | the Try page in the euredact console |
| `demo` | the live demo on euredact.dev |

No `client` means a direct use of the SDK or the API. Nothing stops another
caller from sending a reserved name, so the counts per name are attribution,
not proof of where a request came from.

`configure()` reads the environment variables itself, so it must still be
called — with no arguments if the environment is set. The errors are listed in
[Handling errors](#handling-errors).

### Batches

> **Availability:** public beta, like the rest of the cloud tier. Batches
> need **retention** on the workspace (see below); while batches are not
> enabled on the service, every batch call answers `NotFoundError`
> (`batches_not_enabled`).

A batch hands up to 5,000 documents to the cloud tier and collects the answers
within 24 hours, at a lower price and without your plan's concurrency limit.
It keeps the same promise as `mode: "cloud"`: each document is masked **on
your machine**, and only the masked text is uploaded. What is needed to map the
answers back stays in a **local batch file**, `~/.euredact/batches/<batchId>.json`
(directory `0700`, file `0600`): the originals, their local detections and a
SHA-256 of the masked text sent. The file format is shared with the Python SDK,
so a batch created by one can be resolved by the other.

```ts
import { configure, Batches } from "euredact";

configure({ apiKey: "erk_..." });
const batches = new Batches();
const batch = await batches.create([
  { customId: "invoice-2291", text: invoiceText, countries: ["BE"] },
  { customId: "memo-17", text: memoText, countries: ["NL"] },
]);

// Later, possibly in another process:
const outcome = await batches.results(batch.id);
if (outcome.status === "resolved") {
  for (const [customId, doc] of Object.entries(outcome.documents)) {
    console.log(customId, doc.ok ? doc.result!.redactedText : `${doc.error}: ${doc.message}`);
  }
}
```

**Batches need retention.** The service holds each document until it is
processed and each result until you fetch it, so a workspace that erases
documents on delivery (`retentionMode === "none"`, or 0 hours of retention)
cannot create one. `create()` then throws `CloudError` with status 403 and
`detail.code === "retention_required"`, before anything is uploaded or written
locally. The workspace owner turns retention on in the console, on the
**Account** tab. To check first:

```ts
import { Account, CloudError } from "euredact";

if (!(await new Account().summary()).batchesAvailable) {
  // no retention on this workspace: send the documents with mode: "cloud"
}

try {
  await batches.create(documents);
} catch (err) {
  if (err instanceof CloudError && err.status === 403 && err.detail?.code === "retention_required") {
    // ask the workspace owner to turn retention on
  }
  throw err;
}
```

- **`results()`** returns `not_ended` while the batch runs and changes nothing.
  Once it has ended it maps every document, wipes the originals and leaves a
  text-free receipt; a second call returns `already_resolved`.
- **Integrity.** Each masked text is rebuilt from the file and must match the
  hash the gateway reports before a span is placed. An edited file, a missing
  entry or no file is an error for that document (`local_mismatch`,
  `missing_local_entry`), never the masked text passed off as a result. So is
  a succeeded document whose result has no list of entities
  (`malformed_result`): it is not read as "nothing found".
- **`pending()`**, **`retrieve(id)`**, **`cancel(id)`** (the file stays until
  the finished documents are mapped) and **`purge(id)`**. Receipts and
  unmapped files are cleaned up once the gateway's results expire.
- **In a browser** there is no filesystem: pass `store`, any object with async
  `read`, `write`, `delete` and `list`. In Node, `batchDir` moves the
  directory. `cipher` (`encrypt`/`decrypt`) encrypts the file at rest with a
  key you hold.
- **Limits** checked before anything is masked or uploaded: 5,000 documents,
  unique `customId`s of 1-64 characters from `A-Z a-z 0-9 _ . : -` (the
  gateway's rule, exported as `CUSTOM_ID`), up to 16 countries each (none: the service infers them), a 128 MB body. The 5,000-token limit
  per document is **not** checked by the SDK: it is counted by the model's
  tokenizer on the gateway. A document over it comes back as `too_long`, whose
  message says so; split it and submit the parts.

## `NAME` is now `PERSON_NAME`

The canonical type name is `PERSON_NAME`; `NAME` is a legacy alias, exactly as
`IBAN` aliases `BANK_ACCOUNT`. The placeholder written into redacted text is
`[PERSON_NAME]`. `canonicalType("NAME")` returns the canonical name of any type
name, legacy or current (`"PERSON_NAME"`).

Nothing could have depended on the old value: the type is cloud-only and the
cloud tier was stubbed until this release, so it was never emitted. Code
matching the *string* `"NAME"` should be updated; `LEGACY_TYPE_ALIASES`
publishes the mapping, and `STREET_ADDRESS` → `ADDRESS` and
`NATIONALITY_ETHNICITY` → `SENSITIVE_ATTRIBUTE` are recognised the same way.

## What `countries` actually controls

This is the parameter most often misread, and reading it wrongly leads to
under-redaction in exactly the case you care about — a foreign identifier in a
domestic document. So, precisely:

> `countries` decides how a detection is **attributed and scored**.
> It does **not** decide what gets **found**.

Country-specific patterns for every supported country run on every document,
whatever you declare. Declaring `countries: ["NL"]` does not switch the Belgian
patterns off; it says "this document is Dutch", and anything Belgian that turns
up is still detected and still masked — it is just flagged as sitting outside
what you declared.

The same Belgian national number, under four different calls:

```ts
import { redact } from "euredact";

const text = "Rijksregisternummer 85.07.30-033.61 van onze klant.";

for (const options of [{ countries: ["NL"] },
                       { countries: ["BE"] },
                       {},
                       { countries: ["NL"], countryHint: ["BE"] }]) {
  const result = redact(text, options);
  const [detection] = result.detections;
  console.log(result.redactedText, "|", result.detectionMode,
              "| country:", detection.country,
              "| countryConfidence:", detection.countryConfidence,
              "| outOfScope:", detection.outOfScope);
}
```

```
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | countryConfidence: 0 | outOfScope: true
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | countryConfidence: 0.8807970779778823 | outOfScope: false
Rijksregisternummer [NATIONAL_ID] van onze klant. | inferred | country: BE | countryConfidence: 0 | outOfScope: false
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | countryConfidence: 0.8807970779778823 | outOfScope: true
```

**The masked output is byte-identical in all four.** What moved is the metadata.

| You pass | Effect on what is found | Effect on labelling |
|---|---|---|
| `countries: ["NL"]` | None — every country's patterns still run | Attributed normally; a non-Dutch hit gets `outOfScope: true` and `countryConfidence: 0` |
| `countries: ["BE"]` | None | The Belgian hit is corroborated: `countryConfidence` ~0.88, `outOfScope: false` |
| `countries` omitted | None | `detectionMode: "inferred"`; the country is inferred from the document and nothing is out of scope, because nothing was declared |
| `countryHint: ["BE"]` | None | A *prior*: it corroborates Belgian attribution **without** widening or narrowing scope, so `outOfScope` still reflects `countries` alone |

### How to use each one

- **`countries: [...]`** — you know where the document is from. Use it. It
  improves attribution and makes `outOfScope` meaningful, and it is the
  cheapest path because country inference is skipped.
- **`countries` omitted** — you do not know. The engine infers from the document
  and reports `inferredCountries` with confidences.
- **`countryHint: [...]`** — you have a weak signal (the customer's billing
  country, the mailbox a document arrived in) that should resolve ambiguity
  without declaring scope. Added in 0.3.2 precisely so that a hint could not be
  mistaken for a scope restriction.

### Why it works this way

Until 0.3.2, `countries` *did* gate detection, and 0.3.3 fixed the remaining
case where it "could change which spans were found, not just how they were
labelled". Both were changed deliberately: a redaction library that hides a
Belgian national number because you told it the document was Dutch has failed
at the only job it has. Scoping is a reporting concern; masking is not.

The practical consequence: **do not use `countries` as a filter.** If you only
want Dutch detections in your output, filter on
`detection.country === "NL"` or on `detection.outOfScope` after the call —
the value was still masked in the text either way.

## Country codes

`countries` accepts **ISO 3166-1 alpha-2** codes. The two EU/VAT spellings are
accepted as equivalents: `GB`/`UK` and `GR`/`EL`. Codes are case-insensitive
and whitespace-tolerant.

An **unrecognised** code does not throw — it logs an `[euredact]` warning and
is ignored. Detection is otherwise unchanged: every pattern still runs (see
below). Throwing on
an unknown locale invites callers to wrap the call in `try/catch` and skip
redaction entirely, failing open with unredacted PII.

## Country-independent detection

**`countries` never gates detection.** Every pattern runs on every document,
whatever you pass. The country you declare decides *how a match is labelled*,
never *whether it is found*.

This is the engine's central invariant, enforced by
`src/__tests__/inference.ts`: no value of `countries` may change which spans are
detected. A wrong or missing country cannot cause a miss — silent recall loss is
invisible in testing and surfaces in a breach report, whereas a false positive
is recoverable.

It was not always so. `countries: ["BE"]` used to make a valid Dutch BSN vanish
entirely, because the Dutch patterns were never run:

```ts
redact("Werknemer met BSN 111222333", { countries: ["BE"] });
// before: 'Werknemer met BSN 111222333'   <- leaked
// now:    'Werknemer met BSN [NATIONAL_ID]'
```

Entities found outside the countries you declared are **flagged, not dropped**:

```ts
const [det] = redact("BSN 111222333", { countries: ["BE"] }).detections;
det.outOfScope; // true — detected, masked, and marked as outside your scope
```

So a Belgian IBAN in a document processed with `countries: ["AT"]` is still
detected:

```ts
redact("Rekening: BE68 5390 0754 7034", { countries: ["AT"] });
// -> 'Rekening: [BANK_ACCOUNT]'
```

### Which country a value belongs to

Because every pattern runs, the same digits often match several countries'
schemes. Of the national-ID values in our corpus that pass any country's checksum,
34.7% pass more than one country's (32,827 of 94,528), so the digits alone
cannot decide it — the *document* does.

The engine infers the document's countries from entities that carry their
country in the string, then uses that to resolve the ambiguity:

```ts
redact("Bereikbaar op telefoon 0612345678, mail jan@test.nl");
// inferredCountries: [["NL", 0.98]]   detections: [PHONE (NL), EMAIL]

redact("Kontakt: 0612345678, e-mail jens@test.dk");
// inferredCountries: [["DK", 0.98]]   detections: [NATIONAL_ID (DK), EMAIL]
```

Identical digits, different answer — `0612345678` is both a valid Dutch mobile
number and a valid Danish CPR. Only the surrounding document distinguishes them.

Every inference is auditable: `result.evidence` lists each signal, its weight,
and the span that produced it, in document order.

| Signal | Weight (log-odds) | Measured reliability |
|---|---:|---|
| `e164Prefix` | 4.00 (capped) | 41,402 / 41,402 |
| `bicCountry` | 4.00 (capped) | 2,588 / 2,588 |
| `emailTld` | 4.00 (capped) | 97,865 / 98,949 |
| `vatPrefix` | 2.84 | 19,022 / 20,136 |
| `ibanPrefix` | 1.94 | 110,572 / 126,428 |

Weights are derived from the corpus, not chosen by hand, and are kept identical
to the Python SDK's. The IBAN prefix being weakest is real: a Belgian IBAN in a
Dutch invoice is ordinary, so an account's country is only weak evidence about
the document's.

Confidences are per-country and do **not** sum to 1 — document countries are not
mutually exclusive. A Belgian supplier invoicing a German customer is genuinely
both.

## Chunked documents

A long document is usually redacted in pieces. Each piece is scanned
independently, so a chunk carrying no country signal of its own infers nothing —
even when page 1 identified the document beyond doubt.

```ts
import { DocumentContext } from "euredact";

const ctx = new DocumentContext();
let offset = 0;
for (const page of pages) {
  const result = redact(page, { context: ctx, chunkOffset: offset });
  offset += page.length;
}

// page 1: "Factuur — IBAN NL91ABNA0417164300, info@example.nl"
// page 7: "0612345678"  -> PHONE (NL), not NATIONAL_ID (DK)
```

`chunkOffset` rebases spans recorded in the context so they point into the whole
document; returned detections stay relative to the chunk you passed in. Caching
is disabled automatically while a context is in use, because the result then
depends on evidence the text alone does not determine.

Reuse a context only for chunks of the **same** document.

## BIC detection

BIC is the only bank identifier here with **no check digit**, and characters
5-6 of ordinary uppercase words are frequently valid ISO 3166 country codes
(`DRINGEND` -> `GE`, `HOSPITAL` -> `IT`). Detection is therefore gated:

| Stage | Condition | Result |
|---|---|---|
| Gate 0 | the token also occurs as an ordinary lowercase word in the same document | never emitted |
| Tier 1 | registry hit on the BIC6 institution+country prefix (your registry, or the bundled seed of major banks) | emitted |
| Gate 2 | heading / shouted-word shape | never emitted |
| Tier 2 | `BIC`/`SWIFT` keyword, an IBAN, or a bank block in the enclosing line, record or paragraph | emitted — but a **letters-only** code (`BETALING`, `HOFFMANN`), unless the bundled GLEIF mapping knows the institution, also needs a `BIC`/`SWIFT` label touching it |
| — | none of the above | never emitted |

The package bundles about **10,400 BIC6 prefixes** for the 31 supported countries,
derived from the [GLEIF BIC-to-LEI mapping](https://www.gleif.org/en/lei-data/lei-mapping/download-bic-to-lei-relationship-files),
which SWIFT develops and licenses for redistribution under the BIC/LEI Mapping
Table License Agreement; its required notice is in `NOTICE`. They tell a real
bank from an ordinary word next to an IBAN, but do not by themselves license a
code in bare prose: with that many real prefixes, some words begin with one
(`DERNIERS` → `DERN`+`IE`, an Irish institution). `scripts/refresh_bic_registry.py`
regenerates the list; GLEIF publishes the mapping monthly, and the bundled
copy is refreshed before every quarterly minor release.

The complete SWIFTRef BIC Directory is a commercial product and is not
bundled. Deployments holding it install it at startup, where it works like the
seed — a hit is emitted without context:

```ts
import { setBicRegistry } from "euredact";

setBicRegistry(["ABNANL2A", "INGBNL2A", "BBRUBE"]);   // iterable
setBicRegistry(bic => myDirectory.has(bic));          // membership callable
setBicRegistry(null);                                 // remove
```

The registry is mostly an **accept** signal: a code missing from it falls
through to the context gate and is still detected when banking context is
present — except a letters-only code, the only shape an ordinary word can take,
which then also needs a `BIC`/`SWIFT` label touching it (rules-engine#57).

## `IBAN` is now `BANK_ACCOUNT`

The canonical type name is `BANK_ACCOUNT`; `IBAN` was a legacy alias.
`detection.entityType` is now `"BANK_ACCOUNT"` and the placeholder written into
redacted text is `[BANK_ACCOUNT]`.

`EntityType.IBAN` is kept as an alias with the same value, so
`EntityType.IBAN === EntityType.BANK_ACCOUNT` and code referring to the member
keeps working. Code matching the *string* `"IBAN"` — or the `[IBAN]`
placeholder — must be updated. `LEGACY_TYPE_ALIASES` publishes the mapping.


## Custom Patterns

Register domain-specific PII patterns at runtime:

```ts
import { addCustomPattern, redact } from "euredact";

// Register patterns
addCustomPattern("EMPLOYEE_ID", "EMP-\\d{6}");
addCustomPattern("CASE_REF", "CASE-\\d{8}");

// They are detected alongside built-in PII
const result = redact(
  "Employee EMP-123456, email jan@example.com, ref CASE-20260401"
);
console.log(result.redactedText);
// "Employee [EMPLOYEE_ID], email [EMAIL], ref [CASE_REF]"
```

### How Custom Patterns Work

- `name` becomes the entity type in detections and replacement tags
- `pattern` is a JavaScript regular expression (same syntax as `RegExp`)
- Custom patterns are always active regardless of the `countries` option
- In overlap resolution, custom patterns have higher priority than built-in
  regex-only patterns but lower priority than built-in patterns with a passing
  checksum validator. A custom pattern with a validator that accepts the match
  ranks with the checksummed patterns; on the same span, the built-in one wins

### Validating Matches

A regex alone often matches too much. Give the pattern a `validator` and the
engine checks every match itself, before overlaps are resolved:

```ts
import { addCustomPattern } from "euredact";

// A built-in validator, by name: the same check the engine uses for its own types
addCustomPattern("MEMBER_NO", String.raw`\b\d{12}\b`, { validator: "luhn" });

// Or your own function: it gets the matched text and returns whether to keep it
addCustomPattern("POLICY_NO", String.raw`\bPOL-\d{9}\b`, {
  validator: (value) => {
    const d = value.slice(4);
    let sum = 0;
    for (let i = 0; i < 8; i++) sum += Number(d[i]) * (9 - i);
    return sum % 11 === Number(d[8]);
  },
});
```

- **A rejected match is not a candidate.** The built-in patterns can still claim
  its span, so a phone number your pattern also matched is masked as `[PHONE]`.
  Filtering the results after `redact()` cannot do that: by then the rejected
  match has already won the span and been masked into `redactedText`.
- **What the validator sees:** the matched text, as the patterns read it, after
  Unicode NFC and with digits from other scripts as ASCII. A built-in validator
  checks the whole match, so keep a prefix such as `POL-` out of the pattern, or
  write your own function.
- **Built-in names:** the same names as the Python SDK, such as `luhn`, `iban`,
  `bsn`, `vin` and `imei`. An unknown name throws an `Error`; anything that is
  neither a name nor a function throws a `TypeError`.
- **The function must be synchronous.** Its result is read as a boolean, so a
  `Promise` counts as `true`.
- **A function that throws keeps the match**, and warns once with `console.warn`.
  A broken filter must not leave values in the clear.
- **No rescue, no demotion:** a rejected custom match is simply dropped. It does
  not cast the failed-checksum zone a built-in validator's failure does, and no
  label rescues it.

### Gating on a Nearby Label

A broad pattern, such as eight digits for a claim number, also matches every
other eight-digit number. Give it the words that name it, and a match is kept
only when one of them is nearby:

```ts
addCustomPattern("CLAIM_NO", String.raw`\b\d{8}\b`, { context: ["claim", "schadenummer"] });

redact("Schadenummer: 20260417").redactedText;   // 'Schadenummer: [CLAIM_NO]'
redact("Order 20260417 shipped.").redactedText;  // 'Order 20260417 shipped.'
```

This is the gate the built-in label-gated patterns use: one of the words within
150 characters of the match, either side, or in the header of the column the
match is in, compared case-insensitively. A word matches inside a longer one
(`claim` in `claim_id`), so prefer words that do not occur in ordinary prose.
An empty array throws. `context` and `validator` can be combined.

### Instance Isolation

Custom patterns registered on the module-level function apply to the shared
singleton. For isolated registrations, use separate `EuRedact` instances:

```ts
import { EuRedact } from "euredact";

const a = new EuRedact();
a.addCustomPattern("EMPLOYEE_ID", "EMP-\\d{6}");

const b = new EuRedact();
b.addCustomPattern("CASE_REF", "CASE-\\d{8}");
```

## Card numbers, VINs and licence plates

**Card numbers** (`CREDIT_CARD`) are found in three ways:

- **On their own, by issuer shape and Luhn check:** Visa (16 digits),
  Mastercard (51–55, 16 digits; 2221–2720 only in its printed groups, since a
  compact one is also any reference starting with a 2023–2027 date), Discover
  (6011, 644–649, 65; 16 digits), and American Express (34/37, grouped 4-6-5 or
  4-4-4-3). Groups may be separated by spaces or dashes.
- **Behind a card label, in any other shape:** 12–19 digits that pass Luhn,
  compact or in groups of 3–6 (`Kartennummer: 3714496359590`). The label
  (`card`, `carte`, `Karte`, `kaart`, `carta`, `tarjeta`, `kort`, `Visa`,
  `Mastercard`, `Amex`, `Discover`, `CB`, `PAN`, …) must be on the same line,
  at most 45 characters before the number, with no run of six digits, account,
  IBAN, order or invoice word, or sentence break in between. The number of a
  health, ID, loyalty or SIM card (`Carte Vitale`, `e-card`, `carte grise`, …)
  is not a card number. A label never rescues a failed Luhn check.
- **As a masked number:** three masked groups and four digits
  (`**** **** **** 0947`, `xxxx-xxxx-xxxx-1192`) or visible issuer digits
  (`6759 ****** 4412`, `4539 22•• •••• 8804`) need no label; a shorter mask
  (`Visa **** 4419`, `…4471`) needs a card label in front of it.

**The visible end of a card number or VIN** is masked when its label stands in
front of it: `card ending 4417`, `Visa se terminant par 9082`,
`VIN ending 4471`, `VIN (last six): 4K2287`. The label must be at most 45
(card) or 30 (VIN) characters before a connector, on the same line:

| Language | Connectors |
|---|---|
| English | `ending`, `ends in`, `ending with`, `(last six)`, `last four digits`, `final four` |
| German | `endend auf`, `endet auf`, `Endziffern`, `letzte vier Stellen` |
| French | `se terminant par`, `finissant par`, `les quatre derniers chiffres` |
| Dutch | `eindigend op`, `eindigt op`, `laatste vier cijfers` |
| Italian | `che termina con`, `terminante in`, `ultime quattro cifre` |
| Spanish / Portuguese | `terminada en`, `que termina en`, `últimos cuatro dígitos`, `terminado em` |
| Polish | `kończący się na` |
| Danish / Norwegian / Swedish | `der ender på`, `som slutter på`, `som slutar på` |

The value is 4–8 characters ending in four digits for a VIN, exactly four
digits for a card. A connector without a label (`order ending 4417`), a date
word between label and connector (`the year ending 2025`), and lower-case `vin`
or `fin` are not evidence. `CB`, `PAN`, `VIN` and `FIN` count only in capitals.

**VINs** (`VIN`): the 17-character ISO 3779 form anywhere (no I, O or Q; the
North American check digit is deliberately not enforced, since a mistyped VIN
is still a VIN); in lower case or in its 3-6-8 sections only behind a VIN label
(`VIN`, `FIN`, `Fahrgestellnummer`, `châssis`, `telaio`, `bastidor`, …).

**Licence plates** (`LICENSE_PLATE`) have patterns for AT, BE, CH, DE, DK, ES,
FI, FR, IE, IS, IT, LU, NL, NO, PT, SE and UK. For the UK, the current format
`AB12 CDE` (no I or Q) needs no label and the compact `AB12CDE` needs one
(`registration`, `reg.`, `VRM`, …). Irish plates (`211-D-34872`, `08-KY-1234`)
are matched by year, county code and sequence, not inside a dashed run such as
a MAC address.

## Secret and API Key Detection

Built-in detection for API keys, tokens, and passwords. Always active -- no
configuration required.

### Known-Prefix Patterns

| Pattern | Description |
|---|---|
| `AKIA...` | AWS Access Key ID |
| `ghp_`, `gho_`, `ghs_`, `github_pat_` | GitHub tokens (PAT, OAuth, app, server) |
| `sk_live_`, `pk_live_`, `sk_test_`, `pk_test_` | Stripe secret and publishable keys |
| `sk-`, `sk-ant-` | OpenAI and Anthropic API keys |
| `xoxb-`, `xoxp-`, `xoxa-`, `xoxs-` | Slack tokens |
| `eyJ...` (3-part base64url) | JWT tokens |
| `SG.` | SendGrid API keys |

```ts
const result = redact("My API key is sk-proj-abc123def456ghi789jkl0");
console.log(result.redactedText);
// "My API key is [SECRET]"
```

### Entropy-Based Detection

High-entropy strings (32+ alphanumeric characters) near context keywords like
`key`, `token`, `secret`, `password`, `credential`, `auth`, or `bearer`
(including 12 European language translations) are flagged via Shannon entropy
analysis:

```ts
redact("The api_key is xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO").redactedText;
// "The api_key is [SECRET]"

// Without a context keyword -- not flagged:
redact("identifier: xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO").redactedText;
// "identifier: xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO"
```

## Country Hints

Two options tell the engine about country, and neither restricts what is looked
for:

| Option | Meaning |
|---|---|
| `countries` | **Scope.** Resolves ambiguity, and flags anything attributed elsewhere as `outOfScope`. |
| `countryHint` | **Prior only.** Resolves ambiguity without narrowing scope or flagging anything. |

```ts
// You know this batch is Swedish, but don't want foreign PII marked out of scope:
redact(text, { countryHint: ["SE"] });

// You want anything non-Swedish flagged for review:
redact(text, { countries: ["SE"] });
```

Declaring a country helps where a value is genuinely ambiguous and the document
carries no other signal:

```ts
redact("0708787668", { countryHint: ["SE"] }).detections[0];
// PHONE / SE — without the hint this is a valid Danish CPR and nothing says otherwise
```

`result.detectionMode` reports which happened: `"declared"` if you passed
`countries`, `"inferred"` otherwise.

Passing neither is safe, and is the right default for mixed-origin data: the
engine infers what it can and reports it in `result.inferredCountries`.

## Referential Integrity

When `referentialIntegrity: true`, each unique PII value is mapped to a consistent
label:

```ts
const result = redact(
  "BSN 123456782 en later weer 123456782",
  { countries: ["NL"], referentialIntegrity: true }
);
console.log(result.redactedText);
// "BSN NATIONAL_ID_1 en later weer NATIONAL_ID_1"
```

## Reversible tokenization

`tokenize: true` is for text that has to come back. Each value is replaced by a
token that names its type and nothing else, and the result carries the mapping
that turns tokens back into values:

```ts
import { redact, restore } from "euredact";

const prompt = "Write an email to Joren at joren.janssens@euredact.be or call +32 475 12 34 56 about the invoice.";
const result = redact(prompt, { countries: ["BE"], tokenize: true });
console.log(result.redactedText);
// "Write an email to Joren at EMAIL_K7Q2 or call PHONE_P4RT about the invoice."
console.log(result.tokens);
// { EMAIL_K7Q2: "joren.janssens@euredact.be", PHONE_P4RT: "+32 475 12 34 56" }

const reply = await callYourLlm(result.redactedText);  // sees tokens, never the values
console.log(restore(reply, result.tokens));
// the reply, with the real address and number back in it
```

The suffixes are random; yours will differ. With the [cloud tier](#cloud-tier)
the name is tokenized too (`PERSON_NAME_W3NB`), since person names have no
shape for the rules tier to match on.

Within one call the same value gets the same token, so a prompt that names
someone twice still reads as one person. Across calls it gets a different
token: nothing is retained on the instance, `result.tokens` is the only copy,
and two tokenized documents never reveal that they share a value. That is the
opposite retention model from `referentialIntegrity`, which is why the two
cannot be combined. `redactBatch` tokenizes each text on its own.

A token is `TYPE_` plus four characters from `BCDFGHJKLMNPQRSTVWXZ23456789`
(no vowels or `Y`, no `0`/`1`/`I`/`O`), about 615,000 suffixes. Tokens are kept clear of any token-shaped
string already in the document, so an LLM's reply to a tokenized prompt can
itself be redacted without `restore()` putting the wrong value back.
`restore()` replaces every occurrence, including a token an LLM glued to other
characters (`EMAIL_P4RTs`) — leaving a token behind is the worse failure.
Tokens are found in any case (`email_p4rt`), and a person's token with a form
letter the mapping does not have (`PERSON_NAME_K7Q2z`, a letter a model changed)
becomes the person's full name.

### Keyed tokens: the same token in every call

Pass a secret `tokenKey` (at least 16 bytes, a string or a `Uint8Array`) with
`tokenize: true`, and each token is derived from it instead of drawn. The same
key, type and value give the same token in every call, process and machine, and
in both SDKs. That lets a tokenized dataset be joined on its tokens, or keep one
stable pseudonym for a person across documents:

```ts
import { redact } from "euredact";

const key = process.env.EUREDACT_TOKEN_KEY!;     // keep it with your other secrets
const a = redact("Mail jan@example.be", { countries: ["BE"], tokenize: true, tokenKey: key });
const b = redact("Reply to jan@example.be", { countries: ["BE"], tokenize: true, tokenKey: key });
// Both name the address EMAIL_ plus the same 12 characters. Another key gives an unrelated token.
```

- **Format:** a keyed token is `TYPE_` plus 12 characters from the same
  alphabet. It is derived as HMAC-SHA256 over the type and the exact value, so
  `jan@example.be` and `JAN@example.be` get different tokens, as without a key.
  At 12 characters, two values never share a token in practice. If two ever
  did, the call raises rather than merging them.
- **`restore()`** works as before, with the call's `result.tokens`.
- **The key is the secret.** Whoever has it can derive the token of any value
  they can guess, so a list of candidate addresses can be checked against your
  tokens. Treat it like a password pepper: store it apart from the tokenized
  data, and change it to start new, unlinkable pseudonyms. That is the point of
  pseudonymisation under the GDPR (Art. 4(5)). The SDK never keeps the key:
  not on the result, not in the cache.
- **Without a key** nothing changes: tokens are random per call, and two
  documents never reveal a shared value.

Works in cloud mode via `redactAsync`: tokens are minted locally, after the
response, over the local spans and the service's. What is sent to the service
always carries `[TYPE]` placeholders, never tokens.

### One person, one id

In cloud mode the service says which person names are the same person:
"Jānis Bērziņš", "Jāņa" and "Bērziņa kungs" in one letter are one person.
Each such span carries the person's number in `detection.entity`. With
`tokenize: true` the person then gets one id, with a lower-case letter per way
of writing the name:

```ts
const r = await redactAsync("Jānis Bērziņš rakstīja. Jāņa māte zvanīja.",
  { countries: ["LV"], mode: "cloud", tokenize: true });
r.redactedText;
// 'PERSON_NAME_W3NBa rakstīja. PERSON_NAME_W3NBb māte zvanīja.'
r.tokens;
// { PERSON_NAME_W3NB: 'Jānis Bērziņš', PERSON_NAME_W3NBa: 'Jānis Bērziņš',
//   PERSON_NAME_W3NBb: 'Jāņa' }
```

- **A reader sees one person**, and `restore()` puts each exact form back, so
  an inflected sentence stays grammatical. The letters follow the order in
  which each form first appears; the same form written twice keeps its letter.
- **The bare id restores too.** `result.tokens` maps it to the person's first
  form, so a reply in which an LLM dropped the letter (`PERSON_NAME_W3NB`) is
  still restored rather than leaving a token behind.
- **Restore puts back one name per person, the full name without titles,
  where the reply changed the sentence** (rules-engine#248). Given the whole
  result, `restore(reply, result)` compares the reply with the redacted text sentence by
  sentence (cut at line breaks and after `.`, `!` or `?` followed by
  whitespace, compared without surrounding whitespace). A sentence the
  redacted text has word for word gets each form back exactly, so the
  original text restores byte for byte. In a sentence the reply wrote or
  changed, every token of a person (each letter and the bare id) becomes the
  person's name: an LLM cannot know which form of a name fits a sentence it
  wrote itself, and a genitive or a bare first name would otherwise land in a
  signature. Sentences without tokens are left alone. `restore(reply, result.tokens)`
  still puts every form back exactly, wherever it stands.
- **The names come from the service.** `result.people` lists each person the
  tokens label as `{ entity, name, token }`: the full name without titles, as the service decided
  it, and the person's token without a letter. With a gateway that sends no
  names, or for a person it did not name, a changed sentence gets the fullest
  form the document writes (most words, the first on a tie). Like the token
  mapping, it is personal data; keep it with the mapping, or keep the whole
  result, to restore later.
- **With `tokenKey`**, the id is derived from the person's first form, so it
  is the same keyed token that form gets on its own, and joins across calls
  when that form comes first. Each form's letters are derived from the form
  too: five lower-case letters instead of a counter. So a token stands for
  the same form in every call, and the `tokens` mappings of several calls (chat
  turns, workflow items) can be merged into one without a token taking two
  values. A person whose first form differs between two calls gets two ids.
  Without a key the letters count `a`, `b`, … and are per call.
- **Only spans the service numbers.** The service numbers `PERSON_NAME` spans
  only. A service that sends no numbers, `mode: "rules"`, and every other type
  keep one token per value, without a letter.
- **A long document sent in parts** is numbered over the whole document.
  Each part's answer numbers only its own people, so with `tokenize: true` and
  `groupNames` the SDK keeps every part's numbers and, once every part is back, sends
  one row per part and person name, with that part's number for it, to `POST
  /v1/people/group`. The service keeps each part's grouping and joins the
  parts, so "Jan Peeters" in the first and the last part is one person, and
  each span takes the number of its own row: a "Peeters" who is Jan in one
  part and Marie in another keeps both (rules-engine#247). Each row also
  carries its part's name for the person (`bases`), and the service answers
  with the people of the whole document by name (rules-engine#248). With a key the
  ids are those of the document sent whole. The call carries
  the names, part numbers, person numbers and names only, no text or offsets, and is
  not billed. A gateway that refuses the part numbers (HTTP 422), or more
  rows than the endpoint takes (2,000), gets the document's distinct names
  alone, numbered as for a document sent whole. If that fails too (a gateway
  without the endpoint, an error after the retries, more than 2,000 names or
  a name over 200 characters), that document's names are labelled by exact
  text as before 1.2.0, `detection.entity` is unset on them, and a warning
  says so (`console.warn`). Without `tokenize`, or with `groupNames` off, no call is made.
- **`detection.entity` comes with the tokens.** It is set only when
  `tokenize` and `groupNames` are on, the case where it labels the tokens. Otherwise
  it is unset on every span, for a short document and a long one alike.
- **Token format.** A person's token ends in lower-case letters: `TYPE_XXXX`
  plus `a`–`z`, then `aa`, `ab`, …, or with a key, `TYPE_` plus 12 characters
  plus five letters. Code that parses tokens should accept it.
  `referentialIntegrity` is unchanged: it labels each value.
- **How often it joins wrongly.** On a blind gold set the service's joins
  were right 99.5% of the time (precision 0.995) and found 85.8% of the
  same-person pairs (recall 0.858): 7 wrong joins against 1,477 same-person
  pairs. The wrong joins are of two kinds. A bare given name or surname is
  joined to the only full name in the document that contains it, while the
  writer meant someone else: "Özdemir" for an Ayşe Nur Özdemir whose full name
  is never written, joined to the Mehmet Özdemir who is. And namesakes the
  text tells apart by role or context. A missed join only costs a second id;
  a wrong one puts two people under one id.
- **Turning it off.** `groupNames: false` gives every exact text its own token, as before
  1.2.0, and ignores `detection.entity`. Use it for legal or audit work, where
  two people under one id is unacceptable and a few unjoined forms are fine,
  or when a downstream expects one token per exact form. It needs
  `tokenize: true`.

## Masking style

By default a value becomes its type, `[EMAIL]`. When people must still
recognise it (a support desk confirming a card, a payslip showing an
account), mask it in place instead:

```ts
const doc = "IBAN BE68 5390 0754 7034, mail jan@example.be, postcode 1000 Brussel.";
redact(doc, { countries: ["BE"], maskStyle: "mask" }).redactedText;
// 'IBAN **** **** **** ****, mail *****@***.**, postcode ***** Brussel.'
redact(doc, { countries: ["BE"], maskStyle: "partial" }).redactedText;
// 'IBAN **** **** **** 7034, mail *****@***.**, postcode ***** Brussel.'
redact(doc, { countries: ["BE"], replacement: (d) => `<${String(d.entityType).toLowerCase()}>` }).redactedText;
// 'IBAN <bank_account>, mail <email>, postcode <postal_code> Brussel.'
```

- **`"mask"`** masks an identifier in its own format: every letter and digit
  becomes `maskChar` (`"*"` by default; `"█"` works too), spaces and punctuation
  stay, so `**** **** **** ****` still reads as an IBAN. The identifiers are:
  card, bank account, IBAN, phone, national ID, social-security, tax and VAT numbers, passport, driving licence, residence permit, health insurance, healthcare provider and company numbers, internal IDs, IMEI and VIN. Every other value becomes a fixed shape that tells nothing of its
  length: `*****`, or `*****@***.**` for an e-mail address. A name, an
  address, a postcode or a custom type is `*****`, whatever its length
  (rules-engine#293).
- **`"partial"`** is `"mask"` showing the last four letters or digits of an
  identifier that has at least eight, the ending people print to recognise a
  card or an account. Every other value is the same fixed shape as under
  `"mask"`.
- **`replacement`** is your own function of the `Detection`; it must return
  text, and overrides `maskStyle`. Its results are never cached, since it may
  not be deterministic.
- **Not reversible.** These cannot be combined with `tokenize` or
  `referentialIntegrity`, and `restore()` does not apply. `detections` still
  carries every value and offset.
- **Cloud mode** applies the style to the result. The text sent to the
  service is masked with labels as always.
- Set a default with `new EuRedact({ maskStyle, maskChar, replacement })`;
  a per-call value overrides each.

## Allowlist

Values a caller declares are not PII to them — their own organisation's name,
their own addresses. Set it per call, on the instance, or both; the two merge:

```ts
import { EuRedact } from "euredact";

const sdk = new EuRedact({ allowlist: ["ACME NV", "info@acme.be"] });

const text = "ACME NV: mail info@acme.be or jan@acme.be about IBAN NL91 ABNA 0417 1643 00.";
console.log(sdk.redact(text, { countries: ["NL"] }).redactedText);
// "ACME NV: mail info@acme.be or [EMAIL] about IBAN [BANK_ACCOUNT]."

console.log(sdk.redact(text, { countries: ["NL"], allowlist: ["jan@acme.be"] }).redactedText);
// "ACME NV: mail info@acme.be or jan@acme.be about IBAN [BANK_ACCOUNT]."
```

Matching is whole-span and case-insensitive. A bare string
(`allowlist: "ACME NV"`) throws `TypeError` rather than being iterated into
single letters that exempt nothing. Works in cloud mode via `redactAsync` —
including on types only the model finds, such as `ORGANISATION_NAME` — and
together with `tokenize`.

**Inside a longer cloud span.** The model's spans are not shaped like values:
it may return `ACME NV Brussel` or `Praktijk Dr. Peeters` as one
`ORGANISATION_NAME`. An allowlisted value is never masked, so it is cut out of
a cloud span that contains it as a whole word, and the rest of the span stays
masked under its type: `ACME NV [ORGANISATION_NAME] betaalt.` The cut is in
`exempted` with `ruleKind` `"value"`. Rules detections keep whole-span
matching, and `allowlistDomains` is unaffected.

### Spacing and punctuation

For **structured identifiers** separators are presentational, so an allowlisted
value matches however the document writes it:

```ts
const sdk = new EuRedact({ allowlist: ["NL91ABNA0417164300"] });
sdk.redact("Pay to NL91 ABNA 0417 1643 00.", { countries: ["NL"] }).redactedText;
// 'Pay to NL91 ABNA 0417 1643 00.'   — exempt, despite the spacing
```

Applies to `BANK_ACCOUNT`, `BIC`, `CREDIT_CARD`, `PHONE`, `VAT`, `NATIONAL_ID`,
`SSN`, `TAX_ID`, `PASSPORT`, `DRIVERS_LICENSE`, `RESIDENCE_PERMIT`,
`HEALTH_INSURANCE`, `CHAMBER_OF_COMMERCE`, `IMEI` and `VIN`. It widens the
*spelling*, never the *scope*: a different account is still redacted. Free-text
types stay literal, because `jan.devries@acme.be` and `jandevries@acme.be` are
different mailboxes at most providers.

### Exempting a whole domain

```ts
const sdk = new EuRedact({ allowlistDomains: ["acme.be"] });
sdk.redact("Mail jan@acme.be or piet@acme.be", { countries: ["NL"] }).redactedText;
// 'Mail jan@acme.be or piet@acme.be'
```

`EMAIL` and `URL` only, covering subdomains (`mail.acme.be`). The match is on a
label boundary, so `acme.be` does **not** exempt `evilacme.be`. Entries may be
written `acme.be`, `@acme.be` or `.acme.be`.

Entries are literal: `*@*` is not a wildcard. For a range or a shape that
cannot be listed value by value, use `allowPatterns`, regular expressions that
a detection's **whole** text must match:

```ts
redact("Bel +32 2 555 1234 (centrale) of +32 470 12 34 56.",
  { countries: ["BE"], allowPatterns: [String.raw`\+32 2 555 \d{4}`] }).redactedText;
// 'Bel +32 2 555 1234 (centrale) of [PHONE].'
```

Allow patterns and `excludeTypes` are the options that turn redaction *off*,
so an over-broad one fails toward under-redaction, and silently: `.*@.*` would
disable e-mail redaction entirely. Write them as narrowly as the range they
name, anchor nothing yourself (the whole detection must match), and check
`exempted`, where each kept detection is listed with `ruleKind` `"pattern"`. A
pattern is screened for catastrophic backtracking, as a custom pattern is.

### What was exempted

```ts
const r = redact("Mail jan@acme.be", { countries: ["NL"], allowlistDomains: ["acme.be"] });
for (const e of r.exempted) console.log(e.entityType, e.text, e.rule, e.ruleKind);
// EMAIL jan@acme.be acme.be domain
```

`Exemption` carries `entityType`, `start`, `end`, `text`, the `rule` that
matched as you wrote it, and `ruleKind` (`"value"`, `"domain"`, `"pattern"` or `"type"`). An exempted
span is absent from `detections`, so `exempted` is the only record that it was
found at all.

## Excluding entity types

A deployment whose taxonomy is narrower than euRedact's can switch whole types
off instead of filtering every result itself. Excluded types are neither in
`detections` nor masked:

```ts
const r = redact("Mail anna@acme.be or call +32 470 12 34 56.", {
  countries: ["BE"], excludeTypes: ["PHONE"],
});
r.redactedText;
// 'Mail [EMAIL] or call +32 470 12 34 56.'
for (const e of r.exempted) console.log(e.entityType, e.text, e.rule, e.ruleKind);
// PHONE +32 470 12 34 56 PHONE type
```

Set it once for a deployment with `new EuRedact({ excludeTypes: [...] })`; a per-call
list is merged with it.

- **Nothing is excluded by default.** Every type is detected and redacted
  unless you name it.
- **Names are checked.** Built-in names are case-insensitive, and legacy names
  resolve (`IBAN` is `BANK_ACCOUNT`, `CREDENTIAL` is `SECRET`). A registered
  custom pattern's name works too, spelled as it was registered. An unknown name
  throws, so a typo
  cannot silently switch nothing off.
- **It applies to each span's final type.** In
  `NHS Number: 5556953627` the digits also pass the Austrian SVNr check.
  Excluding `HEALTH_INSURANCE` leaves them in the text; it does not let them
  be masked as an `SSN` instead.
- **Every excluded detection is recorded** in `result.exempted`, with
  `ruleKind: "type"` and the type's name as `rule`, so an audit can see what
  was deliberately left in.
- **In `mode: "cloud"`** an excluded rules type is still masked in the text
  sent to the service. The option decides what comes back, not what may leave
  your machine. Model types (`JOB_TITLE`, `FINANCIAL_AMOUNT`, …) are filtered
  from the merged result.
- **An excluded type never uncovers another type's text.** The cloud model
  can give one stretch of text two types: `Fedasil` is an organisation and, in
  context, a sensitive attribute; `Rotterdam` in `Geboorteplaats: Rotterdam`
  is a `LOCATION` inside a `SENSITIVE_ATTRIBUTE`. Excluding one type leaves the
  text masked by the other. Overlapping spans are masked as one stretch under
  one placeholder, and when a non-sensitive type covers the same text as
  `MEDICAL_CONDITION`, `SENSITIVE_ATTRIBUTE` or `BIOMETRIC_REF`, the
  placeholder names the non-sensitive type (`Imam` is `[JOB_TITLE]`), so the
  mask does not disclose the special category. `detections` still lists every
  span with its own type.
- **It fails safe.** A type you do not name is masked, including one a later
  release adds. That is why there is no include list (next section).
- **A type is one switch.** `INTERNAL_ID` covers employee and customer numbers
  as well as ticket and case numbers; excluding it leaves all of them in.

### Why there is no include list

There is no `includeTypes`, and that is deliberate.

An include list ("mask only `EMAIL` and `PHONE`") decides what to leave in the
text **by omission**. Every type not on the list stays in clear, and that
includes every type a later release adds. When euRedact learns a new national
identifier, a caller with an include list would not get it masked. Nothing
would tell them: the output would look redacted, and the new identifier would
be readable in it until someone noticed and updated the list. An upgrade, which
should only ever mask more, would become a possible leak.

`excludeTypes` fails the other way. A type it does not name is masked, so a
type added later arrives masked, where you can see it and decide, rather than
missing, where you cannot. If a downstream system accepts only some types,
exclude the ones it cannot take, and check `result.exempted` after an upgrade.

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
    |              or labels
    v
RedactResult
```

### Suppression Zones

When a regex matches a pattern that has a checksum validator but the checksum
fails, the span is recorded. A validator-less match of **the same entity type**
contained in it is *demoted* below every other candidate — not deleted. A failed
checksum is evidence against that type, not against the span, and demotion can
never silence a detection the way deletion could.

### Deduplication Priority

When multiple patterns match overlapping spans, the engine resolves conflicts
using a priority system:

| Tier | What |
|---:|---|
| 3 | **Validated** — a checksum validator passes *and* the document corroborates its country |
| 2 | **Custom patterns** registered via `addCustomPattern()` |
| 1 | **Regex-only**, and validated patterns whose country the document does not corroborate |
| 0 | **Postal codes** — a bare digit run, the weakest evidence in the engine |
| -1 | **Demoted** — a validator-less match inside a failed checksum of *its own type* |

Within a tier, ranking is: longer span, then stronger country evidence, then
whether the country was declared. **Span length outranks country** deliberately:
preferring the declared country over the longest match truncates entities — with
`countries: ["BE"]` the Belgian phone pattern claimed 11 of the 14 characters of
`06 12 34 56 78` and left three digits exposed. Country can change *which*
country is attributed, never *what* is masked.

Two tiers are less obvious than they look:

- **A passing checksum does not automatically win.** A weak checksum fits by
  luck — a mod-11 scheme accepts a random number about one time in eleven — so a
  validated candidate from a country the document shows no trace of drops to
  tier 1. Entities that carry their own country vouch for themselves (an IBAN
  emits evidence for its own country), so a foreign IBAN in a domestic invoice
  keeps tier 3.
- **Nothing is deleted for failing a checksum.** A failed checksum demotes
  rather than removes, and only candidates of *the same entity type*: it is
  evidence against that type, not against the span. Deleting instead removed 454
  detections across the corpus, of which 454 overlapped real labelled PII.

## Performance

Measured on one core (Apple Silicon M3 Pro, Node 22.12), all 31 countries
loaded, `detectDates: true`, cache off, over two cohorts sampled evenly from the
corpus: 3,000 distinct short records and 611 distinct real documents. Median per
document, 10th–90th percentile in brackets:

| Input | Latency | Throughput |
|---|---:|---:|
| Short record (~190 chars) | 154 µs <br><sub>89 – 237</sub> | 6,494 docs/s |
| Real document (~3,450 chars) | 1.43 ms <br><sub>1.04 – 1.96</sub> | 699 docs/s |

These figures were measured at 0.4.0. On one Linux machine (4 cores,
Node.js 24) with the same inputs for every version (3,000 corpus records and
200 identifier-dense documents of 3,450 characters), the mean CPU time per
document moved from 0.32 ms and 5.1 ms (0.4.0) to 0.46 and 7.5 (0.8.0), 0.57
and 11.2 (1.0.0) and 0.50 and 8.5 (1.1.0). Of 1.0.0's extra cost on
dense text, the repeated context windows and one currency check are fixed; the
rest is the cost of the checks #152 added so that real values are no longer
dropped (rules-engine#176).

Cost tracks identifier density rather than length: the per-candidate cue and
suppressor checks dominate, so a form-like document dense in national IDs costs
several times an ordinary chat log of the same size.

No optional accelerator is needed or offered. The Python SDK ships an
`[fast]` extra (RE2 / Aho-Corasick) because CPython's regex engine is the
bottleneck there; V8's has literal prefilters that make it unnecessary here.
On the same inputs this SDK runs about 2–3× faster than the accelerated Python
path (1.8× on short records, 2.7× on dense documents; 6.6–7.4× in the 0.4.0
measurements), so adding a native addon — and with it the loss of
bundler, edge-runtime and Deno compatibility — would buy nothing.

| Package | |
|---|---:|
| Tarball | 402 kB |
| Unpacked | 1.51 MB, 121 files |
| Runtime dependencies | **0** |

The 1.2.0 package as npm serves it: a 401,507-byte tarball, 1,509,840 bytes and
121 files unpacked (`npm view euredact@1.2.0 dist.unpackedSize dist.fileCount`).
It is the same as a clean build, the way the publish workflow makes the package:
`npm ci && npm run build && npm pack`. An earlier figure here (232 kB) came from
a stale local build (rules-engine#148). 1.1.0 was 344 kB and 113 files; 1.2.0
adds keyed tokens, the masking styles, custom-pattern validators, people
grouping and the per-sentence restore, in both builds (rules-engine#201, #265).
The bundled BIC prefix list accounts for about 60 kB of the tarball, shipped in
both the ESM and CJS builds.

## CommonJS

```js
const { redact } = require("euredact");
```

## Browsers

The package bundles for a page as published. Its only platform dependency is a
SHA-256 digest (the result-cache key) and a random index (token suffixes); on
Node both come from `node:crypto`, and a bundler targeting the browser (esbuild,
webpack, Rollup, Vite) follows the `browser` field in `package.json` to a build
that uses `crypto.getRandomValues` and a synchronous SHA-256 of its own, checked
against `node:crypto` byte for byte. `redact` runs entirely in the page, and so
does the local half of `redactAsync({ mode: "cloud" })`: only the masked text
leaves it.

```js
import { redact } from "euredact";   // esbuild --platform=browser, webpack, Vite
```

## Versioning

From 1.0.0 the public API follows Semantic Versioning: within 1.x nothing in it
is removed, renamed or changed in meaning. It covers:

- the exported functions, classes and options, result fields, `EntityType`
  names and error classes;
- the placeholder formats: `[TYPE]` by default, `TYPE_N` with `referentialIntegrity: true`
  (one value keeps its *N* until `clear()`), and `TYPE_XXXX` with `tokenize: true`
  (four characters from `BCDFGHJKLMNPQRSTVWXZ23456789`, what `restore()` reads);
  cloud mode always sends the service `[TYPE]`;
- the country codes: ISO 3166-1 alpha-2, with `UK` and `EL` for `GB` and `GR`
  (`availableCountries()`).

What is detected is not part of that promise. A new or stricter pattern, a leak
fix or a changed type is a detection change, never breaking: new detection
ships in a minor release (quarterly: February, May, August, November), a leak
fix in a patch release whenever needed.

**Supported versions:** 1.2.x is current and receives every fix; 1.1.x
receives fixes for values left unredacted until 2027-03-09, and 1.0.x until
2027-02-21; 0.x is unsupported.
When the next minor ships, the previous one receives leak fixes for three more
months. Details:
[Versioning](https://github.com/euredact/euredact#versioning).

## License

Apache-2.0
