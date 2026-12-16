# EuRedact

**European PII redaction SDK -- euRedact Core**

---

euRedact Core is the open-source, pure-Python SDK for detecting and redacting
personally identifiable information (PII) in European text data. It covers 31 countries with a two-pass
architecture: liberal pattern matching in the first pass, followed by suppression
filters and checksum validation in the second. The library has zero required
dependencies, is thread-safe, and produces immutable detection objects.

## Quick Start

```bash
pip install euredact
```

It supports the Python versions still maintained, 3.11 to 3.14
(`requires-python` is `>=3.11`); 3.10 reached its end of life in October 2026.

```python
import euredact

result = euredact.redact("Mijn BSN is 111222333 en IBAN NL91ABNA0417164300.")
print(result.redacted_text)
# "Mijn BSN is [NATIONAL_ID] en IBAN [BANK_ACCOUNT]."

print(result.detections)
# [Detection(entity_type=<EntityType.NATIONAL_ID>, ...), Detection(entity_type=<EntityType.BANK_ACCOUNT>, ...)]
```

## Features

- **31 European countries** (see list below)
- **41 PII entity types** (29 from the rules engine, 11 from
  [euRedact Cloud](#cloud-tier), and `OTHER`, the cloud client's fallback):
  national IDs, IBANs, phone numbers, email addresses, VAT numbers, license plates, VIN, credit cards, BIC/SWIFT, IMEI, GPS
  coordinates, UUIDs, social handles, MAC addresses, IP/IPv6 addresses, health
  insurance numbers, passport numbers, driver's licenses, secrets/API keys, and more
- **Secret/API key detection:** known-prefix patterns for AWS, GitHub, Stripe,
  OpenAI, Slack, JWT, SendGrid, plus Shannon entropy-based detection for generic
  high-entropy tokens near context keywords
- **Custom patterns:** register your own regex patterns for domain-specific PII
  types at runtime via `add_custom_pattern()`, with an optional checksum or
  function to validate each match and words that must appear near it; list and
  remove them with `custom_patterns()` and `remove_custom_pattern()`
- **Masking style:** labels (`[EMAIL]`) by default, or masked in place
  (`**** **** **** ****`), with the last four visible (`**** **** **** 7034`),
  or your own replacement function
- **Explainable detections:** every rules detection names the rule that found
  it (`detection.rule`)
- **Reversible tokenization:** `tokenize=True` swaps values for `EMAIL_K7Q2`-style
  tokens and `restore()` puts them back — for prompts that go to an LLM and
  come back
- **Allowlist:** values that are never redacted, such as your own organisation's
  name and addresses, per call or per instance; whole domains; and regular
  expressions for ranges (`allow_patterns`)
- **Type filter:** `exclude_types` leaves whole types in the text (there is
  deliberately no include list; see [Why there is no include list](#why-there-is-no-include-list))
- **Checksum validation:** IBAN mod-97, Luhn (credit cards), and 30+ country-specific
  national ID checksums (e.g., Dutch BSN 11-proof, Belgian national number modulo)
- **Priority-aware deduplication:** when matches overlap, validated patterns
  (with passing checksums, corroborated by the document's country) win over
  custom patterns, which win over regex-only patterns; a failed checksum demotes
  same-type matches rather than deleting them, so it can never silence a
  detection
- **Two-pass detection:** liberal regex matching followed by suppression filters
  that eliminate false positives
- **Context-aware:** keyword proximity checks and structural detection (JSON field
  names, CSV headers) for ambiguous patterns like dates of birth, and the label
  before a partial value (`VIN ending 4471`, `card ending 4417`)
- **Country self-detection:** infers a document's countries from the entities
  that carry one, so an ambiguous value resolves without the caller naming a
  country — and `countries=` never gates what is looked for
- **Fast:** ~1.1 ms for a short record, ~9 ms for a 3,500-character document
  with `[fast]` installed — though cost tracks identifier density more than
  length (see [Performance](#performance))
- **Zero required dependencies** (`pip install euredact[fast]` adds optional acceleration)
- **Thread-safe,** immutable `Detection` objects (frozen dataclasses)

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
| restrict scope to the countries I operate in | `countries=["NL", "BE"]` |
| keep detection wide but resolve ambiguity | `country_hint=["DE"]` |
| send a prompt to an LLM and restore the reply | `tokenize=True`, then [`restore()`](#euredactrestore) |
| keep relationships visible across a whole session | `referential_integrity=True` |
| never redact my own company name or addresses | `allowlist=[...]`, or `EuRedact(allowlist=[...])` |
| never redact anything at my own domain | `allowlist_domains=["acme.be"]` |
| never redact a range, such as my own switchboard numbers | `allow_patterns=[r"\+32 2 555 \d{4}"]` |
| leave whole types in the text (job titles, amounts) | `exclude_types=["JOB_TITLE", "FINANCIAL_AMOUNT"]`, or `EuRedact(exclude_types=[...])` — see [Excluding entity types](#excluding-entity-types) |
| mask only some types, for a downstream with a fixed taxonomy | exclude the others with `exclude_types`; there is no include list, see [why](#why-there-is-no-include-list) |
| audit what the allowlist or `exclude_types` kept in the document | `result.exempted` |
| catch person names, employers, job titles, diagnoses | `mode="cloud"` — see [Cloud tier](#cloud-tier) |
| include dates of birth | `detect_dates=True` |
| redact a document too large for one call | `context=` + `chunk_offset=` — see [Chunked documents](#chunked-documents) |
| detect an identifier the engine does not know | [`add_custom_pattern()`](#euredactadd_custom_pattern) |
| check each custom match with a checksum or my own function | `add_custom_pattern(..., validator="luhn")` — see [Validating Matches](#validating-matches) |
| match a broad custom pattern only next to its label | `add_custom_pattern(..., context=["claim"])` — see [Gating on a Nearby Label](#gating-on-a-nearby-label) |
| drop or list custom patterns at runtime | `remove_custom_pattern(name)`, `custom_patterns()` |
| keep a value recognisable: `**** 7034` instead of `[CREDIT_CARD]` | `mask_style="partial"` — see [Masking style](#masking-style) |
| write my own replacement for each value | `replacement=lambda d: ...` |
| see why something was masked | `detection.rule` — see [`Detection`](#detection) |
| isolate tenants from each other | one `EuRedact()` instance each — see [Instance Isolation](#instance-isolation) |
| free PII held in memory | `clear()` |


EuRedact provides both module-level functions (using a shared singleton) and an
instance-based `EuRedact` class. The module-level API is the easiest way to get
started; the class-based API gives you isolated instances with separate caches
and custom pattern registrations.

### Module-Level Functions

#### `euredact.redact()`

```python
euredact.redact(
    text: str,
    *,
    countries: list[str] | None = None,
    country_hint: list[str] | None = None,
    context: DocumentContext | None = None,
    chunk_offset: int = 0,
    mode: str = "rules",
    referential_integrity: bool = False,
    tokenize: bool = False,
    token_key: str | bytes | None = None,
    group_names: bool = True,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
    idempotency_key: str | None = None,
    chunking: str | Chunking = "auto",
) -> RedactResult
```

Main entry point. Detects and redacts PII in the given text. Every option is
keyword-only.

**What is looked for**

| Parameter | Default | Description |
|---|---|---|
| `text` | — | Input text to scan. Longer than `max_input_length` raises `ValueError`. |
| `countries` | `None` | ISO 3166-1 alpha-2 codes that define **scope** (e.g. `["NL", "BE"]`). `None` loads all 31. This never gates what is looked for: a detection attributed elsewhere is flagged `out_of_scope`, never dropped. Passing a bare string raises `TypeError`. `mode="cloud"` needs at least one, and takes several (at most 16) for a document that spans them: the local pass and the service's rules run all of them; none raises `ValueError`. See [Country codes](#country-codes). |
| `country_hint` | `None` | A **prior only**. Helps resolve an ambiguous value without narrowing scope or flagging anything out of scope. See [Country Hints](#country-hints). |
| `detect_dates` | `False` | Include `DOB` and `DATE_OF_DEATH`. Off by default: a bare date without keyword or structural context is deferred to the cloud tier. When on, the engine applies keyword and JSON/CSV-header checks. |

**How the output looks**

The three output styles are mutually exclusive in practice — pick at most one.

| Parameter | Default | Description |
|---|---|---|
| *(none)* | — | Default: each span becomes `[ENTITY_TYPE]`. |
| `referential_integrity` | `False` | Replace each distinct value with a consistent label (`EMAIL_1`). Labels persist **on the instance** across calls, so two documents sharing a value get the same label. See [Referential Integrity](#referential-integrity). |
| `tokenize` | `False` | Replace each value with a reversible token (`EMAIL_K7Q2`) and return the token → value mapping in `result.tokens`; pass it to [`restore()`](#euredactrestore). Tokens are unique to the **call**, so nothing is retained. Cannot be combined with `referential_integrity`. See [Reversible tokenization](#reversible-tokenization). |
| `token_key` | `None` | With `tokenize=True`: a secret (`str` or `bytes`, at least 16 bytes) that makes each token **derived** rather than random, the same for the same value in every call and in both SDKs. Raises without `tokenize`. See [Keyed tokens](#keyed-tokens-the-same-token-in-every-call). |
| `group_names` | `True` | With `tokenize=True` in cloud mode: one person's names share one id, a letter per form. `False` gives each exact text its own token. Raises without `tokenize`. See [One person, one id](#one-person-one-id). |
| `mask_style` | `"label"` | What replaces a value: `"label"` (`[EMAIL]`), `"mask"` (an identifier such as a card, account, phone or ID number in its own format with every letter and digit replaced by `mask_char`; any other value as `*****`, or `*****@***.**` for an e-mail address) or `"partial"` (as `"mask"`, showing the last four of an identifier with at least eight letters and digits). Not reversible; not with `tokenize` or `referential_integrity`. See [Masking style](#masking-style). |
| `mask_char` | `"*"` | The character `"mask"` and `"partial"` write. |
| `replacement` | `None` | A function of the `Detection` returning the text to write in its place; overrides `mask_style` and disables the cache. |
| `allowlist` | `None` | Values never to redact, matched whole and case-insensitively, merged with the instance's list. Structured identifiers (IBAN, phone, VAT, …) also match across spacing and hyphenation. Applies to cloud-tier types too. See [Allowlist](#allowlist). |
| `allowlist_domains` | `None` | Domains whose addresses are never redacted, e.g. `["acme.be"]`. Applies to `EMAIL` and `URL` only, and covers subdomains. See [Allowlist](#allowlist). |
| `allow_patterns` | `None` | Regular expressions; a detection whose whole text matches one is left in the text and listed in `exempted` (`rule_kind` `"pattern"`). Merged with the instance's list. See [Allowlist](#allowlist). |
| `exclude_types` | `None` | Entity types neither reported nor masked, e.g. `["JOB_TITLE"]`; merged with the instance's list. Unknown names raise. See [Excluding entity types](#excluding-entity-types). |

**Long documents and tiers**

| Parameter | Default | Description |
|---|---|---|
| `mode` | `"rules"` | `"rules"` runs locally. `"cloud"` masks locally first, then sends the masked text to the euRedact service, which adds the model-only types (person names, organisations, job titles, diagnoses). See [Cloud tier](#cloud-tier). |
| `chunking` | `"auto"` | `mode="cloud"` only: a document over the service's input cap is split, sent in parts and merged into one result. `"off"` sends it whole (an oversized one raises `TooLargeError`); a `Chunking` sets the part size, overlap and more. Raises `ValueError` in rules mode. See [Long documents in cloud mode](#long-documents-in-cloud-mode). |
| `idempotency_key` | `None` | `mode="cloud"` only: sent as the request's `Idempotency-Key`, so the same key returns the same job instead of running and billing the document again. Generated per call when omitted. Raises `ValueError` in rules mode. See [What the service said](#what-the-service-said-resultcloud). |
| `context` | `None` | Share country evidence across the chunks of one document, so a chunk with no country signal of its own is still scored against the rest. Pass the same [`DocumentContext`](#documentcontext) to every chunk. Disables the cache. See [Chunked documents](#chunked-documents). |
| `chunk_offset` | `0` | Where this chunk starts in the whole document. Used only to rebase spans recorded in `context`; returned detections are always relative to `text`. |
| `cache` | `True` | Reuse the result for an identical input and configuration. Set `False` for one-off calls on sensitive text, or when timing the engine. Ignored with `tokenize=True`, which mints fresh tokens and keeps no mapping, and with a `context`. |

#### `euredact.redact_batch()`

```python
euredact.redact_batch(
    texts: list[str],
    *,
    countries: list[str] | None = None,
    country_hint: list[str] | None = None,
    mode: str = "rules",
    referential_integrity: bool = False,
    tokenize: bool = False,
    token_key: str | bytes | None = None,
    group_names: bool = True,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
) -> list[RedactResult]
```

Redact PII from multiple texts at once. More efficient than calling `redact()` in
a loop because country configs are loaded once. Returns results in the same order
as the input.

#### `euredact.aredact()`

```python
async euredact.aredact(
    text: str,
    *,
    # every keyword argument of redact(), with the same defaults:
    countries, country_hint, context, chunk_offset, mode,
    referential_integrity, tokenize, token_key, group_names, allowlist,
    allowlist_domains, allow_patterns, exclude_types, mask_style, mask_char,
    replacement, detect_dates, cache, idempotency_key, chunking,
) -> RedactResult
```

Async version of `redact()`, with exactly its keyword arguments. Offloads
CPU-bound work to a thread pool so it doesn't block the event loop.

#### `euredact.aredact_batch()`

```python
async euredact.aredact_batch(
    texts: list[str],
    *,
    # the keyword arguments of redact_batch(), with the same defaults:
    countries, country_hint, mode, referential_integrity, tokenize, token_key,
    group_names, allowlist, allowlist_domains, allow_patterns, exclude_types,
    mask_style, mask_char, replacement, detect_dates, cache,
    max_concurrency: int = 4,
) -> list[RedactResult]
```

Async batch redaction with controlled concurrency. Processes texts concurrently in
a thread pool. `max_concurrency` limits parallel threads (default 4). Returns
results in input order.

#### `euredact.redact_iter()`

```python
euredact.redact_iter(
    texts: Iterator[str],
    *,
    # the keyword arguments of redact_batch(), with the same defaults:
    countries, country_hint, mode, referential_integrity, tokenize, token_key,
    group_names, allowlist, allowlist_domains, allow_patterns, exclude_types,
    mask_style, mask_char, replacement, detect_dates, cache,
) -> Iterator[RedactResult]
```

The batch forms (`redact_batch`, `aredact_batch`, `redact_iter`) take no
`context`, `chunk_offset`, `idempotency_key` or `chunking`: those belong to one
document. For one call per chunk, see [Chunked documents](#chunked-documents).

Lazy iterator that yields results one at a time. Useful for processing large
datasets without loading all results into memory. Loads country configs once on
the first item.

#### `euredact.add_custom_pattern()`

```python
euredact.add_custom_pattern(
    name: str,
    pattern: str,
    validator: str | Callable[[str], bool] | None = None,
    context: list[str] | None = None,
) -> None
```

Register a custom regex pattern. Matches are reported with `name` as the entity
type. `validator`, optional, filters the matches inside the engine: a built-in
validator's name (`"luhn"`, `"iban"`, ...) or your own function. `context`,
optional, keeps a match only when one of its words is nearby. See
[Custom Patterns](#custom-patterns) below for details and examples.

#### `euredact.remove_custom_pattern()` and `euredact.custom_patterns()`

```python
euredact.remove_custom_pattern(name: str) -> bool
euredact.custom_patterns() -> list[CustomPattern]
```

`remove_custom_pattern` removes every custom pattern registered under `name`
and clears the result cache; it returns whether any was removed.
`custom_patterns` lists what is registered, in order, as `CustomPattern(name,
pattern, validator, context)`. A service that reloads its configuration can
drop and re-add patterns without a new instance.

#### `euredact.clear()`

```python
euredact.clear() -> None
```

Releases the shared instance's result cache and referential-integrity labels,
for long-running processes that must not keep PII in memory. Custom patterns
stay registered.

#### `euredact.restore()`

```python
euredact.restore(text: str, tokens: RedactResult | Mapping[str, str]) -> str
```

Put the original values back into text that derives from a `tokenize=True`
result — typically an LLM's reply to the tokenized prompt. Pass the result
itself: a sentence the reply changed then gets each person's full name, and
every other value comes back exactly. Pass only `result.tokens` (as stored
apart, for instance) and every value comes back exactly, wherever it stands.
See [One person, one id](#one-person-one-id) and
[Reversible tokenization](#reversible-tokenization).

#### `euredact.available_countries()`

```python
euredact.available_countries() -> list[str]
```

Returns a sorted list of supported ISO country codes (e.g. `["AT", "BE", "BG", ...]`).

### Instance-Based API (`EuRedact` Class)

For applications that need isolated instances (separate caches, separate custom
patterns), use the `EuRedact` class directly:

```python
from euredact import EuRedact

instance = EuRedact()

# Register custom patterns on this instance only
instance.add_custom_pattern("CASE_REF", r"CASE-\d{8}")

# Redact using this instance's configuration
result = instance.redact("See CASE-20260401 for details", countries=["NL", "BE"])
print(result.redacted_text)
# "See [CASE_REF] for details"
```

The `EuRedact` class exposes the same methods as the module-level API: `redact()`,
`redact_batch()`, `aredact()`, `aredact_batch()`, `redact_iter()`, `clear()`,
`add_custom_pattern()`, `remove_custom_pattern()` and `custom_patterns()`.

```python
EuRedact(
    *,
    max_input_length: int = 10_485_760,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    cloud_client: CloudClient | None = None,
)
```

| Parameter | Default | Description |
|---|---|---|
| `max_input_length` | `10_485_760` (~10 MB) | Longest document `redact()` accepts, in characters. Above it, `ValueError` — split the input or raise the ceiling. |
| `allowlist` | `None` | Values never to redact, for every call on this instance: your own organisation's name, its own addresses. Merged with the per-call `allowlist`. See [Allowlist](#allowlist). |
| `allowlist_domains` | `None` | Domains never to redact, for every call on this instance. Merged with the per-call value. |
| `allow_patterns` | `None` | Regular expressions; a detection whose whole text matches one is never redacted, for every call on this instance. Merged with the per-call value. |
| `exclude_types` | `None` | Entity types never reported or masked, for every call on this instance. Merged with the per-call value. See [Excluding entity types](#excluding-entity-types). |
| `mask_style`, `mask_char`, `replacement` | `None` | The default replacement for every call on this instance; a per-call value overrides each. |
| `cloud_client` | `None` | The client `mode="cloud"` sends through, for every call on this instance. `CloudClient(CloudConfig(api_key=..., base_url=...))` gives the instance its own key and endpoint, so one process can serve several accounts without `configure()`. Anything with `redact(text, country=..., idempotency_key=...)` and `group_people(names, parts=None, groups=None, bases=None)` returning a `euredact.cloud.Grouping` works. The instance does not close it. Default: a client from `configure()`, per call. |

State held on the instance — the result cache, referential-integrity labels and
custom patterns — is per instance, which is what makes one instance per tenant
the right default. `clear()` releases the cache and the label mapping.

### Return Types

#### `DocumentContext`

```python
from euredact import DocumentContext

ctx = DocumentContext()
for offset, chunk in chunks:
    result = euredact.redact(chunk, context=ctx, chunk_offset=offset)
```

Shares country evidence across the chunks of one document, so a chunk carrying
no country signal of its own is still scored against what the rest of the
document showed. Pass the same object to every chunk, with `chunk_offset` set
to where the chunk starts. Passing a context disables the result cache, because
the result then depends on evidence from other chunks rather than on the text
alone.

| Method | Description |
|---|---|
| `add(evidence, chunk_offset=0)` | Record a chunk's evidence. `redact()` calls this for you. |
| `evidence()` | Every signal gathered so far, spans rebased onto the whole document. |

Not supported in cloud mode: pass the whole document, and cloud mode splits it
itself when it is over the input cap (see
[Long documents in cloud mode](#long-documents-in-cloud-mode)).

#### `RedactResult`

Returned by `redact()` and all batch/async variants.

```python
@dataclass
class RedactResult:
    redacted_text: str          # The input text with PII replaced
    detections: list[Detection] # All PII spans found
    source: str = "rules"       # Detection backend ("rules")
    degraded: bool = False      # reserved: always False in 1.x

    # Country inference — see "Country-independent detection"
    inferred_countries: tuple[tuple[str, float], ...] = ()  # (country, confidence), strongest first
    evidence: tuple[CountryEvidence, ...] = ()              # every signal, with the span behind it
    detection_mode: str = "declared"                        # "declared" if countries= was passed,
                                                            # "inferred" otherwise
    tokens: dict[str, str] = {}                             # token -> original value; only with tokenize=True
    exempted: list[Exemption] = []                          # spans the allowlist or exclude_types kept, with the rule
    cloud: CloudInfo | None = None                          # mode="cloud" only: job id, model, cost,
                                                            # unplaced findings — see "What the service said"
    review: Review | None = None                            # mode="cloud" only: the review recommendation
                                                            # — see "Confidence and review"
```

#### `CountryEvidence`

```python
@dataclass(frozen=True)
class CountryEvidence:
    country: str               # ISO code the signal points to
    source: str                # what carried it: "iban_prefix", "e164_prefix", "vat_prefix", "bic_country" or "email_tld"
    log_odds: float            # how strongly, as a log-odds weight; the weights add up per country
    span: tuple[int, int]      # offsets in the normalised text that was scanned
```

One signal behind `result.inferred_countries`. See [Which country a value
belongs to](#which-country-a-value-belongs-to).

#### `Detection`

A single PII span. Frozen dataclass (immutable, hashable).

```python
@dataclass(frozen=True)
class Detection:
    entity_type: EntityType | str  # PII category (EntityType enum or custom name)
    start: int                     # Start offset in the original text
    end: int                       # End offset (exclusive) in the original text
    text: str                      # The matched substring
    source: DetectionSource        # "rules" or "cloud"
    country: str | None            # ISO code of the matched country, or None for shared/custom patterns
    confidence: str | None = "high"  # "high" | "medium" | "low" — see below; None for an unscored cloud span
    country_confidence: float = 0.0  # How strongly the document supports `country`, in [0, 1].
                                     # 0.0 means the attribution rests on a checksum alone.
    out_of_scope: bool = False       # True when attributed outside the declared `countries`.
                                     # Flagged, never dropped.
    score: float | None = None       # Cloud spans: the calibrated score in [0, 1]; None otherwise
    rule: str | None = None          # Rules detections: the rule that found it; None for cloud spans
    entity: int | None = None        # Cloud PERSON_NAME spans: the person, the same number on each of their spans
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
| `None` | a span the cloud model found that the service did not score (a model without calibration, an older service). None is invented: a model span is not checksum-backed *(rules-engine#108)* |

For a span the cloud model found (`source` is `cloud`), the same three labels
come from its calibrated `score` instead — see [Confidence and
review](#confidence-and-review). Filter on the source too when you need only
checksum-backed detections:

```python
strict = [d for d in result.detections
          if d.source == "rules" and d.confidence == "high"]
```

A `"low"` detection is the honest description of a mistyped, OCR'd or invented
identifier: the shape and the label agree, the check digit does not. Earlier
versions dropped these, which meant a redaction library printed in full an
identifier it had recognised and rejected.

#### Confidence and review

With `mode="cloud"`, a model that ships a calibration (gen 15 onward) scores
what it finds *(rules-engine#178)*:

- **`Detection.score`**, for each cloud span: a calibrated estimate, in [0, 1],
  that the redaction is warranted. `confidence` is its label: `"high"` at
  0.95 and above, `"medium"` at 0.80 and above, `"low"` below. Rules spans
  keep the labels above and have no score.
- **`RedactResult.review`**, for the document:

  ```python
  @dataclass(frozen=True)
  class Review:
      score: float | None          # P(the document still holds a value the model missed)
      recommended: bool = False    # the Workspace's review setting marks it (off by default)
      basis: str | None = None     # "off", "threshold", "budget" or "warming_up"
      flags: tuple[str, ...] = ()  # "health", "special_category", "biometric",
                                   # "identifiers", "financial": kinds of data redacted
      uncertain: tuple[Detection, ...] = ()  # the cloud spans labelled "low"
  ```

Both are `None` for a rules-only result, a model without calibration, or an
older service. `flags` covers every type redacted in the result, including the
ones the local rules masked before the call, which the service saw only as
placeholders. The same fields come back from `Jobs` and `Batches`; spans in
`review.uncertain` are in the same offsets as `detections`.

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

#### What a label in front of a value decides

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

For custom patterns registered via `add_custom_pattern()`, `entity_type` is a
plain string (e.g. `"EMPLOYEE_ID"`) rather than an `EntityType` enum member.

#### `DetectionSource`

String enum: `"rules"` or `"cloud"`.

## Batch processing and concurrency

Three entry points, and the difference between them is memory and ordering, not
detection. All three load the country configurations once instead of per
document, which is the whole reason to prefer them to a loop.

| Call | Shape | Use when |
|---|---|---|
| `redact_batch(texts)` | `list[str] -> list[RedactResult]` | you have a list and want it back in order |
| `aredact_batch(texts, max_concurrency=4)` | `list[str] -> list[RedactResult]`, awaited | you are in async code; work runs in a thread pool |
| `redact_iter(texts)` | `Iterator[str] -> Iterator[RedactResult]` | the input does not fit in memory |

```python
import asyncio
import euredact

docs = ["Mijn BSN is 111222333.", "IBAN NL91ABNA0417164300."]

# Synchronous, order preserved.
for result in euredact.redact_batch(docs, countries=["NL"]):
    print(result.redacted_text)

# Async, four at a time. The engine is CPU-bound, so this offloads to threads
# rather than pretending to be I/O.
results = asyncio.run(euredact.aredact_batch(docs, countries=["NL"], max_concurrency=8))

# Streaming: nothing accumulates.
with open("corpus.txt") as fh:
    for result in euredact.redact_iter(fh, countries=["NL"]):
        ...
```

`max_concurrency` defaults to 4. Raising it past your core count does not help —
the work is regex matching, not waiting.

### Reuse one instance

The module-level functions share a single hidden instance, which is usually what
you want. Construct your own when you need the configuration to be per-tenant:
custom patterns, an allowlist and the result cache all live on the instance.

```python
from euredact import EuRedact

engine = EuRedact(allowlist=["ACME Corporation"])
engine.add_custom_pattern("CASE_REF", r"CASE-\d{8}")

engine.redact_batch(
    ["ACME Corporation, ref CASE-20260401, BSN 111222333."], countries=["NL"]
)[0].redacted_text
# 'ACME Corporation, ref [CASE_REF], BSN [NATIONAL_ID].'
```

Reusing an instance is what makes the cache useful across documents. Instances
are safe to share across threads and across concurrent async tasks.

### Tokens and referential labels do not span a batch

`tokenize=True` mints tokens **per call**, so item 3 of a batch does not share a
token with item 1 even for the same value. If two documents must agree on a
label, redact them as one text, or use `referential_integrity=True`, whose
`TYPE_n` numbering is per instance rather than per call.

## Cloud tier

> **Status: public beta, from 16 November 2026.** Keys are issued through the
> sign-up at euredact.dev. The service is in beta: its model and the fields it
> returns may still change, while the SDK's cloud API (functions, options,
> result fields, error classes) is covered by the 1.x promise in
> [Versioning](https://github.com/euredact/euredact#versioning). The rules engine is unaffected:
> `mode="rules"` is the default and works without a key.

The rule engine catches what has a shape: IBANs, national IDs, phone numbers,
anything with a checksum. It cannot catch what does not — a person's name, an
employer, a diagnosis, a job title. euRedact Cloud, the cloud tier, adds a fine-tuned model
asked only *what did the rules miss?*

```bash
pip install 'euredact[cloud]'
```

```python
import euredact

euredact.configure(api_key="erk_...")          # or configure() with EUREDACT_API_KEY set
result = euredact.redact(text, countries=["BE"], mode="cloud")

result.source                                   # "cloud"
[(d.entity_type, d.text) for d in result.detections]
# [(<EntityType.PERSON_NAME>, 'Bas Verhoeven'), (<EntityType.PHONE>, '+32 ...')]
```

`mode="cloud"` **raises** `NotConfiguredError` when the tier is not configured.
It never falls back to rules-only output: a caller who believes names and
diagnoses were checked, and ships a document that only had its phone numbers
masked, is the one failure this library must not have.

`aredact()` takes the same arguments from async code:

```python
result = await euredact.aredact(text, countries=["BE"], mode="cloud")
```

`CloudClient` and `AsyncCloudClient` in `euredact.cloud` are the transport
underneath. They send exactly the text they are given and return spans relative
to it: the local masking happens in `redact()`, not in the client. Use them
directly only with text you have already masked.

Retries carry an `Idempotency-Key`, so a retry after a timeout cannot bill
twice. `Retry-After` is obeyed. A document that outlives the service's sync
window is polled transparently — callers never write that branch. A document
over the input cap is split and sent in parts by `redact()`
([below](#long-documents-in-cloud-mode)); the client itself never splits, and
raises `TooLargeError` (413) for oversized input.

### Long documents in cloud mode

The service refuses a request over 5,000 tokens. In `mode="cloud"` the SDK
splits a longer document itself (`chunking="auto"`, the default), sends the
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
  tokens); `result.cloud.job_id` is `None` when the document was split.
- **Fail closed.** If any part fails, the call raises and returns nothing. The
  error's `chunks_completed` says how many parts were answered (and billed)
  before it. A part the service still refuses with 413 is halved and resent.
- **Retries.** With an `idempotency_key`, each part's key is derived from it
  (`key:index:hash`), so retrying the whole call bills no completed part twice.
- **A value found in one part is masked in all of them**: the same text
  elsewhere in the document is masked too (`propagate`, on by default). A
  surname alone, where another part had the full name, is not.
- **Review.** `result.review` covers the document: `recommended` if any part
  was, the flags combined, and the score the chance that some part still holds
  a miss, `1 - prod(1 - score)`.

```python
from euredact import Chunking

result = euredact.redact(text, countries=["NL"], mode="cloud", chunking=Chunking(
    max_chars=12_000,          # longest part, in characters
    overlap_chars=300,         # repeated from the part before; 0 for none
    splitter=None,             # your own cut points: pages, sections, messages
    concurrency=1,             # parts in flight; a free plan queues further requests
    max_chunks=None,           # refuse a longer document before anything is sent
    propagate=True,
    on_chunk=None,             # called with a ChunkInfo after each part, for progress
))
```

`chunking="off"` sends every document whole, as before: an oversized one raises
`TooLargeError` and nothing is billed. Splitting has a cost in quality as well
as money. The model reads each part without the others, so a part that only
says "she" or a surname has less to go on than the whole letter; how much that
costs has not been measured yet. Cut at your document's real boundaries with
`splitter` where it has them.

### What leaves your machine

Be precise about this, because it is the question a security review asks first.

In `mode="cloud"` the rules engine runs **on your machine first**, and only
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
original, so `detections` always index the document you passed in.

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

- `detect_dates` has no effect. The local pass always runs with dates on,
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

`mode="cloud"` does this for you with our model. The same pattern works with
any other model — your own, or a general-purpose LLM — and that is what
`tokenize=True` is for:

```python
import euredact

prompt = "Stuur een mail naar Bas Verhoeven (bas@example.nl) over NL91ABNA0417164300."

# 1. Mask locally. Nothing has left the process.
local = euredact.redact(prompt, countries=["NL"], tokenize=True)
local.redacted_text
# 'Stuur een mail naar Bas Verhoeven (EMAIL_S5SH) over BANK_ACCOUNT_5XXR.'
local.tokens
# {'BANK_ACCOUNT_5XXR': 'NL91ABNA0417164300', 'EMAIL_S5SH': 'bas@example.nl'}

# 2. Send only the masked text to any model, ours or someone else's.
answer = call_your_model(local.redacted_text)

# 3. Put the real values back locally.
euredact.restore(answer, local.tokens)
```

The token suffixes are random per call, so yours will differ.

**Read that output carefully: `Bas Verhoeven` is still there.** That is the
whole trade-off and it is why the cloud tier exists. The local engine masks what
has a shape — the e-mail address and the IBAN — and cannot mask a name, an employer or
a diagnosis, because it cannot find them. So this pattern keeps every identifier
the engine detects inside your process and sends the prose, names included.
`mode="cloud"` sends that same masked prose to a model trained to find the
names in it.

Either way the prose leaves. If names must not leave your infrastructure
either, no hosted model can help; run one yourself against
`local.redacted_text`.


### What the service said: `result.cloud`

A cloud result carries `cloud`, what the service reported beside the spans;
it is `None` on a rules-only result.

```python
result = euredact.redact(text, countries=["BE"], mode="cloud",
                         idempotency_key="invoice-2291-v1")
result.cloud.job_id         # 'job-7f3a…': support, Jobs.retrieve, replays
result.cloud.model_version  # the model that answered; None when only rules ran
for item in result.cloud.unlocated:
    print(item.entity_type, item.text)   # found, but not placed: nothing masked for it
usage = result.cloud.usage
if usage:
    print(usage.tokens, usage.billing_rate, usage.credits)
    for factor in usage.factors:
        print(factor.code, factor.types or "", factor.detail)
```

- **`idempotency_key`** is sent as the request's `Idempotency-Key`: the same
  key returns the same job instead of running and billing the document again.
  One is generated per call when omitted. It applies to `mode="cloud"` only.
- **`usage`** is the total the request was charged and the reasons for it,
  never a cost per step. `credits` is `round(tokens × billing_rate)`, the
  formula the service debits by. The factor codes are `rules_only`,
  `document_length`, `instructions`, `dense_document`,
  `special_category_check` (with the `types` that triggered it),
  `long_document` and `batch_rate`; a code added later still arrives, as its
  string. `None` when the service does not report it or reported it
  malformed: a cost report never fails a redaction.
- **`unlocated`** lists what the model found but could not match to a
  position in the text it was sent. Nothing was masked for these.
- **Batch documents** carry `model_version` and `unlocated`; no `job_id` or
  `usage`, which belong to the batch (`Batch.tokens`, `Batch.credits_charged`,
  `Batch.billing_rate`).

All four types are frozen dataclasses, exported from `euredact`:

```python
@dataclass(frozen=True)
class CloudInfo:
    job_id: str | None = None          # None for a batch document
    model_version: str | None = None   # None when only rules ran
    usage: Usage | None = None         # None from older services, batch documents, or a malformed block
    unlocated: tuple[Unlocated, ...] = ()

@dataclass(frozen=True)
class Unlocated:
    text: str                          # what the model reported
    entity_type: EntityType | str      # e.g. EntityType.PERSON_NAME; unknown types stay strings

@dataclass(frozen=True)
class Usage:
    tokens: int                        # every model call the document triggered
    billing_rate: float                # 1.0, or e.g. 0.75 for a batch
    credits: int                       # round(tokens * billing_rate): what was debited
    factors: tuple[UsageFactor, ...] = ()

@dataclass(frozen=True)
class UsageFactor:
    code: str                          # see the list above; new codes arrive as strings
    detail: str = ""                   # one sentence from the service
    types: tuple[str, ...] | None = None  # special_category_check only
```

**Retrying safely.** Pass your own `idempotency_key` when your code may send the
same document twice: after a timeout of your own, from a retried queue message
or a restarted worker. Derive it from something stable (an invoice number plus
a version), not from a random value per attempt. A replay returns the same
`result.cloud.job_id` and is not billed again.

### Account, past jobs and the batch list

Everything an API key may do on the service is reachable from the SDK. What
needs a signed-in person (logging in, minting keys, settings, members, terms)
is not, because a key cannot do it.

| Call | Service endpoint | Returns |
|---|---|---|
| `Account().summary()` | `GET /v1/account` | `AccountSummary` |
| `Account().credits()` | `GET /v1/account/credits` | `Credits` |
| `Account().credit_history(limit=50)` | `GET /v1/account/credits/history` | `list[CreditEntry]`, newest first; `limit` 1–500 |
| `Account().usage(days=30)` | `GET /v1/account/usage` | `list[UsageDay]` |
| `Account().usage_by_key(days=30)` | `GET /v1/account/usage/by-key` | `list[KeyUsage]` |
| `Account().keys()` | `GET /v1/account/keys` | `list[ApiKey]` |
| `Account().revoke_key(key_id)` | `POST /v1/account/keys/{id}/revoke` | `KeyRevocation` |
| `Jobs().retrieve(job_id)` | `GET /v1/jobs/{id}` | `Job` |
| `Batches().list(limit=20)` | `GET /v1/batches` | `list[Batch]`, newest first; `limit` 1–100 |

`Credits.balance` is what is left in all: this period's Budget
(`credits.budget`: `granted`, `remaining`, `expires_at`) plus prepaid extra
volume (`credits.extra`: `remaining`, `next_expiry`, `expiring_next`). A call
uses the Budget first, then extra volume; Budget left at `expires_at` lapses.
"How much is left this month" is `credits.budget.remaining`. Either breakdown
is `None` when the service sends none — an account without a Budget, or an
older service — and `raw` keeps the whole answer.

```python
from euredact.cloud import Account, Batches, Jobs

with Account() as account:
    summary = account.summary()
    if summary.quota_remaining is not None and summary.quota_remaining < 100:
        print(f"{summary.quota_remaining} documents left today")
    credits = account.credits()
    if credits.budget is not None:          # this period's Budget, used first
        print(f"{credits.budget.remaining} left this period, until {credits.budget.expires_at}")
    if credits.extra is not None:           # prepaid extra volume, used after the Budget
        print(f"{credits.extra.remaining} extra, {credits.extra.expiring_next} expiring {credits.extra.next_expiry}")
    for day in account.usage(days=7):
        print(day.day, day.documents, day.tokens, day.failures)
    for key in account.keys():
        print(key.id, key.name, key.active, key.last_used_at)

with Jobs() as jobs:
    job = jobs.retrieve("job-7f3a…")
    if job.result is not None:
        print(job.result.redacted_text)

with Batches() as batches:
    for batch in batches.list(limit=20):
        print(batch.id, batch.status, batch.documents, batch.credits_charged)
```

#### Creating the clients

`Account`, `Jobs`, `Batches`, `CloudClient` and `AsyncCloudClient` all read the
configuration `euredact.configure()` set. Setting `EUREDACT_API_KEY` is not
enough on its own: `configure()` reads it, so call it once. Each also
accepts:

- **`config=`**, a `CloudConfig` of its own, for a second key or another
  endpoint: `Account(config=euredact.cloud.CloudConfig(api_key="erk_…"))`.
- **`client=`**, an `httpx.Client` you own: for a proxy, custom TLS, or a mock
  transport in your tests. A client you pass in is not closed by the SDK.

Use them as context managers, or call `close()`, so the connection pool is
released. One instance can make any number of calls.

**From asyncio code** (FastAPI and the like): `Account` and `Jobs` are
synchronous. Each call is one short request, so run it on a thread:

```python
summary = await asyncio.to_thread(account.summary)
job = await asyncio.to_thread(jobs.retrieve, job_id)
```

#### What each call returns

Every value is a frozen dataclass. Each has `raw`, the service's JSON as
received, so a field the SDK does not type yet is still reachable; and every
field is `None` when the service left it out or sent the wrong type, rather
than the call failing.

```python
class AccountSummary:
    tenant_id: str | None; tenant_name: str | None; active: bool | None
    member_since: str | None          # ISO date
    role: str | None
    retention_mode: str | None        # "ttl", or "none": text discarded on delivery
    payload_ttl_hours: int | None     # 0 under "none"
    documents_today: int | None; documents_this_month: int | None
    tokens_this_month: int | None; failures_24h: int | None
    daily_quota: int | None           # None: no daily quota on this account
    quota_remaining: int | None
    active_keys: int | None
    batches_available: bool | None    # batches need retention ("ttl")

class Credits:
    balance: int | None; granted: int | None; spent: int | None
    unit: str | None                  # "tokens"
    budget: Budget | None             # None: no Budget, or an older service
    extra: Extra | None

class Budget:                         # this period's, used first
    granted: int | None; remaining: int | None
    expires_at: str | None            # ISO timestamp; what is left lapses then

class Extra:                          # prepaid extra volume, used after the Budget
    remaining: int | None
    next_expiry: str | None; expiring_next: int | None

class CreditEntry:                    # rolled up per minute, reason and direction
    at: str | None                    # ISO timestamp
    delta: int | None                 # negative for a debit
    reason: str | None; count: int | None
    job_id: str | None; source_ref: str | None

class UsageDay:
    day: str | None                   # ISO date
    documents: int | None; tokens: int | None
    failures: int | None; rules_only: int | None   # None inside a KeyUsage series

class KeyUsage:                       # the busiest keys one by one; the rest
    key_id: int | None                # rolled into one entry with key_id None
    name: str | None
    documents: int | None; tokens: int | None; failures: int | None
    series: tuple[UsageDay, ...]

class ApiKey:                         # never the secret: shown once, when minted
    id: int | None; name: str | None; created_by: str | None
    created_at: str | None; last_used_at: str | None; revoked_at: str | None
    active: bool | None

class KeyRevocation:
    id: int | None
    keys_remaining: int | None
    locked_out: bool | None           # True: no active key left; mint one in the console
    self_revoked: bool | None         # True: you revoked the key this client uses

class Job:
    job_id: str
    status: str                       # "queued", "running" or "succeeded"
    created_at: str | None
    result: RedactResult | None       # set once succeeded
```

`Batch` gained four fields beside `id`, `status`, `counts` and the timestamps:
`documents` (int), `tokens` (`{"prompt": n, "completion": n}`),
`credits_charged` (int) and `billing_rate` (float, e.g. `0.75`).

#### Retrieving a job

`redact(mode="cloud")` already waits for its job, polling past the service's
synchronous window, so most code never needs `Jobs`. It is for:

- **Support and audits:** look up `result.cloud.job_id` later.
- **A caller that stopped waiting:** a job the client gave up polling on
  (`poll_timeout_s`) may still finish; retrieve it by id.

A failed or rejected job raises (`CloudError` with status 502, `TooLargeError`)
rather than returning a status. The result is over the text the service
received: under `mode="cloud"` that is the locally masked text, so its offsets
and `redacted_text` are not your original's. Results are kept for the
account's retention period (`AccountSummary.payload_ttl_hours`), and not at all
under `retention_mode == "none"`; after that, `ResultExpiredError`.

#### Revoking a key

`revoke_key` is the one write an API key may make, for a key that leaked. It
is sent once and never retried. Revoking the key the client itself uses
succeeds and reports `self_revoked=True`; every later call with it fails with
status 401. When `locked_out` is `True`, no active key is left and only a
person in the console can mint one.

#### Handling errors

All errors derive from `euredact.cloud.CloudError`, which carries `status`
(the HTTP status, or `None` for a network failure) and `detail` (the service's
JSON detail). Catch the specific ones first: `RateLimitedError` is a subclass
of `QuotaExceededError`.

```python
from euredact.cloud import (
    CloudError, InsufficientCreditsError, NotFoundError, QuotaExceededError,
    RateLimitedError, ResultExpiredError, TooLargeError,
)

try:
    result = euredact.redact(text, countries=["BE"], mode="cloud",
                             idempotency_key=f"invoice-{invoice.id}-v{invoice.version}")
except RateLimitedError:
    ...  # rate limit still hit after every retry: back off, then retry the same key
except QuotaExceededError as exc:
    ...  # daily quota used up (exc.detail["used"], exc.detail["limit"]): wait for tomorrow
except InsufficientCreditsError as exc:
    ...  # Budget and extra volume spent: exc.balance left, exc.required needed,
         # exc.shortfall to top up. Wait for the next period, or top up
except TooLargeError:
    ...  # over the input cap with chunking="off", or a part that cannot be split further
except CloudError as exc:
    ...  # anything else; exc.status says what
```

| Error | Status | When | Retried by the SDK |
|---|---|---|---|
| `NotConfiguredError` | — | no API key configured, or `httpx` missing | no |
| `CloudError` | 401 | the key is wrong or revoked | no |
| `InsufficientCreditsError` | 402 | the Budget and extra volume are spent; `balance`, `required`, `shortfall`, `prompt_tokens` and `max_response_tokens` say by how much | **no**: it will not clear before the next period or a top-up |
| `CloudError` | 403 | the service refused the call. Account calls are accepted with an API key while the service does not require a browser `Origin`; if that changes they answer 403 | no |
| `CloudError` | 403 | `Batches.create` on a workspace without retention: `detail["code"] == "retention_required"` (see [Batches](#batches)) | no |
| `NotFoundError` | 404 | no such job, batch or key — or another account's; also every batch call, `list()` included, while batches are not enabled on the service (`batches_not_enabled`) | no |
| `CloudError` | 409 | `revoke_key` on a key already revoked | no |
| `ResultExpiredError` | 410 | the job's result is past retention | no |
| `TooLargeError` | 413 | the document is over the input cap and `chunking="off"` (with chunking on, a refused part is halved and resent); also a rejected job | no |
| `QuotaExceededError` | 429 | the daily document quota is used up | **no**: it will not clear before the day does |
| `RateLimitedError` | 429 | the edge's rate limit, still hit after every retry | yes, `max_retries` times with backoff |
| `InferenceFailedError` | 502 | the job ran and failed (the service answers `"inference failed"`), whether on the request or while the SDK polls; `job_id` and `reason` say which and why | **no**: asking again returns the same failed job, so it is raised at once instead of after `poll_timeout_s` |
| `CloudError` | 5xx, `None` | the service or the network failed | yes for reads and `redact`; never for `revoke_key` |

**Availability:** like the rest of the cloud tier, these calls are in public
beta: the service may add fields to its answers, and the SDK's API for them is
covered by the 1.x promise. The batch
calls, `Batches.list()` included, answer `NotFoundError` until batches are
enabled on the service (see [Batches](#batches)).

### `euredact.configure()`

```python
euredact.configure(
    api_key: str | None = None,
    *,
    base_url: str | None = None,
    timeout_s: float = 90.0,
    poll_timeout_s: float = 900.0,
    max_retries: int = 3,
    headers: dict[str, str] | None = None,
    client: str | None = None,
) -> CloudConfig
```

| Parameter | Default | Environment variable | Description |
|---|---|---|---|
| `api_key` | — | `EUREDACT_API_KEY` | Your API key. Required; `configure()` raises without one. The variable is read by `configure()`, not by the cloud calls. |
| `base_url` | `https://api.euredact.dev` | `EUREDACT_BASE_URL` | Service endpoint. Must be `https://`; plain `http://` is refused except to `localhost`, `127.0.0.1` or `::1`, so the key and the text never travel unencrypted. |
| `timeout_s` | `90.0` | — | Per-request timeout. |
| `poll_timeout_s` | `900.0` | — | Ceiling for polling a document that outlives the synchronous window. |
| `max_retries` | `3` | — | Retries for `5xx`, timeouts and the edge's rate-limit `429`. Each carries an `Idempotency-Key`, so a retry after a timeout cannot bill twice, and `Retry-After` is obeyed. A `429` for the daily quota is not retried: it raises `QuotaExceededError` at once, and a `402` raises `InsufficientCreditsError` at once. |
| `headers` | `None` | — | Extra headers sent with every request. |
| `client` | `None` | `EUREDACT_CLIENT` | The integration making the calls and its own version: `"n8n/0.1.0"`. Sent as the `X-Euredact-Client` header on every request, so usage can be told apart by integration. The name is up to 32 lowercase letters, digits and hyphens; the version after `/` up to 32 letters, digits and `.+-`; anything else raises `ValueError`. Set it in an integration built on euredact; an application calling euredact directly leaves it out. See [Integration names](#integration-names). |

Every request also carries `X-Euredact-SDK: euredact-python/1.2.0`, the SDK and its version, whether or not `client` is set. The service uses it to tell SDK versions apart; it carries nothing about you or your documents.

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
called — but with no arguments if the environment is set. Errors are
`NotConfiguredError`; `InsufficientCreditsError` (402, the Budget and extra
volume spent); `InferenceFailedError` (502, the job ran and failed, raised at
once with its `job_id`); `QuotaExceededError` (429, the daily quota) and its
subclass `RateLimitedError` (429 from the rate limit, after retries);
`TooLargeError` (413, oversized input with `chunking="off"`); `NotFoundError` (404); `ResultExpiredError` (410); and `CloudError` for
the rest, with `status` and `detail`.

`countries` takes one country, several (at most 16, rules-engine#209), or none.
With none, the local pass runs every country's patterns, as local mode does,
and the request carries the countries it inferred from the original text,
strongest first, at most 16: the masked text leaves the service little to
infer from. If it inferred none, the request carries no country and the
service infers its own (rules-engine#279). Inferred countries go with
`"countries_inferred": true`, so the service records them as inferred, not
declared; a `cloud_client` that does not take `countries_inferred` gets the countries
without the flag. A country you give always wins.
The result's `inferred_countries` is the SDK's own inference, or the service's when the SDK's
pass found nothing and so sent no country. `CloudClient.redact(text)`, which has
no local pass, sends no country when given none; its result carries the
service's `inferred_countries`, `[code, score]` pairs strongest first.

Options the service cannot honour raise rather than being ignored:
`country_hint`, `context`/`chunk_offset` and `referential_integrity`. `tokenize`, `allowlist` and `allowlist_domains` are honoured: the SDK applies them to
the spans the service returns and rebuilds the text from those.

### Batches

> **Availability:** public beta, like the rest of the cloud tier. Batches
> need **retention** on the workspace (see below); while batches are not
> enabled on the service, every batch call answers `NotFoundError`
> (`batches_not_enabled`).

A batch hands up to 5,000 documents to the cloud tier and collects the answers
within 24 hours, at a lower price and without your plan's concurrency limit.
It keeps the same promise as `mode="cloud"`: the rules engine masks each
document **on your machine**, and only the masked text is uploaded.

Because the answers arrive hours later, the SDK keeps what it needs to map
them back in a **local batch file**, `~/.euredact/batches/<batch_id>.json`
(directory `0700`, file `0600`). It holds each original, its local detections
and a SHA-256 of the masked text that was sent. None of it is uploaded.

```python
from euredact.cloud import Batches

batches = Batches()                     # uses euredact.configure(...)
batch = batches.create([
    {"custom_id": "invoice-2291", "text": invoice_text, "countries": ["BE"]},
    {"custom_id": "memo-17",      "text": memo_text,    "countries": ["NL"]},
])

# Later, possibly in another process on the same machine or share:
outcome = batches.results(batch.id)
if outcome.status == "resolved":
    for custom_id, doc in outcome.documents.items():
        if doc.ok:
            print(custom_id, doc.result.redacted_text)
        else:
            print(custom_id, "failed:", doc.error, doc.message)
```

**Batches need retention.** The service holds each document until it is
processed and each result until you fetch it, so a workspace that erases
documents on delivery (`retention_mode == "none"`, or 0 hours of retention)
cannot create one. `create()` then raises `CloudError` with status 403 and
`detail["code"] == "retention_required"`, before anything is uploaded or
written locally. The workspace owner turns retention on in the console, on the
**Account** tab. To check first:

```python
from euredact.cloud import Account, CloudError

if not Account().summary().batches_available:
    ...  # no retention on this workspace: send the documents with redact(mode="cloud")

try:
    batch = batches.create(documents)
except CloudError as exc:
    if exc.status == 403 and exc.detail.get("code") == "retention_required":
        ...  # ask the workspace owner to turn retention on
    raise
```

- **`results()`** returns `not_ended` while the batch runs, and changes
  nothing. Once the batch has ended it maps every document, wipes the originals
  and leaves a text-free receipt; a second call returns `already_resolved`. A
  batch is never mapped twice.
- **Integrity.** Each document's masked text is rebuilt from the local file
  and must match the hash the gateway reports before a span is placed. An
  edited file, a missing entry or no file at all (another machine, a purged
  batch) is an error for that document (`local_mismatch`,
  `missing_local_entry`) — never the masked text passed off as a result. So is
  a succeeded document whose result has no list of entities
  (`malformed_result`): it is not read as "nothing found".
- **`pending()`** lists batches whose local file still waits to be mapped, so
  a restarted worker can resume. `retrieve(id)` and `cancel(id)` talk to the
  gateway; cancelling keeps the file until the finished documents are mapped.
- **Clean-up.** Receipts are deleted, and unmapped files expired and wiped,
  once the gateway's results expire; `purge(id)` deletes a file by hand.
- **Where the file lives.** `Batches(batch_dir=...)` for a directory several
  workers share, or `store=` for any object with `read`, `write`, `delete` and
  `list` (a key-value store, for example). `cipher=` takes an object with
  `encrypt(bytes)` and `decrypt(bytes)` to encrypt the file at rest with a key
  you hold; the SDK has no cryptography dependency and does not pick a scheme.
- **In an asyncio application** (FastAPI, say), call the methods through
  `asyncio.to_thread`, for example `batch = await asyncio.to_thread(batches.create,
  docs)`. Each call is short: it returns when its own upload, status request or
  download is done, never when the batch is. `create()` does the local masking
  for every document, though, so running it on a thread also keeps that work
  off the event loop.
- **Limits** checked before anything is masked or uploaded: at most 5,000
  documents, unique `custom_id`s of 1-64 characters from `A-Z a-z 0-9 _ . : -`
  (the gateway's rule, `euredact.cloud.batches.CUSTOM_ID`), up to 16 countries
  per document (none: the service infers them), and a 128 MB body. The 5,000-token limit per document is **not** checked by the
  SDK: it is counted by the model's tokenizer on the gateway, which the SDK does
  not have, and no character count decides it reliably. A document over it
  comes back as an error with code `too_long`, whose message says so; split
  it and submit the parts.

## `NAME` is now `PERSON_NAME`

The canonical type name is `PERSON_NAME`; `NAME` is a legacy alias, exactly as
`IBAN` aliases `BANK_ACCOUNT`. The placeholder written into redacted text is
`[PERSON_NAME]`. `canonical_type("NAME")` returns the canonical name of any
type name, legacy or current (`"PERSON_NAME"`).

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
whatever you declare. Declaring `countries=["NL"]` does not switch the Belgian
patterns off; it says "this document is Dutch", and anything Belgian that turns
up is still detected and still masked — it is just flagged as sitting outside
what you declared.

The same Belgian national number, under four different calls:

```python
import euredact

text = "Rijksregisternummer 85.07.30-033.61 van onze klant."

for kwargs in ({"countries": ["NL"]},
               {"countries": ["BE"]},
               {},
               {"countries": ["NL"], "country_hint": ["BE"]}):
    result = euredact.redact(text, **kwargs)
    detection = result.detections[0]
    print(result.redacted_text, "|", result.detection_mode,
          "| country:", detection.country,
          "| country_confidence:", round(detection.country_confidence or 0, 2),
          "| out_of_scope:", detection.out_of_scope)
```

```
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | country_confidence: 0 | out_of_scope: True
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | country_confidence: 0.88 | out_of_scope: False
Rijksregisternummer [NATIONAL_ID] van onze klant. | inferred | country: BE | country_confidence: 0 | out_of_scope: False
Rijksregisternummer [NATIONAL_ID] van onze klant. | declared | country: BE | country_confidence: 0.88 | out_of_scope: True
```

**The masked output is byte-identical in all four.** What moved is the metadata.

| You pass | Effect on what is found | Effect on labelling |
|---|---|---|
| `countries=["NL"]` | None — every country's patterns still run | Attributed normally; a non-Dutch hit gets `out_of_scope=True` and `country_confidence=0.0` |
| `countries=["BE"]` | None | The Belgian hit is corroborated: `country_confidence=0.88`, `out_of_scope=False` |
| `countries=None` | None | `detection_mode="inferred"`; the country is inferred from the document and nothing is out of scope, because nothing was declared |
| `country_hint=["BE"]` | None | A *prior*: it corroborates Belgian attribution **without** widening or narrowing scope, so `out_of_scope` still reflects `countries` alone |

### How to use each one

- **`countries=[...]`** — you know where the document is from. Use it. It
  improves attribution and makes `out_of_scope` meaningful, and it is the
  cheapest path because country inference is skipped.
- **`countries=None`** — you do not know. The engine infers from the document
  and reports `inferred_countries` with confidences.
- **`country_hint=[...]`** — you have a weak signal (the customer's billing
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
`detection.country == "NL"` or on `detection.out_of_scope` after the call —
the value was still masked in the text either way.

## Country codes

`countries=[...]` accepts **ISO 3166-1 alpha-2** codes. The two EU/VAT
spellings are accepted as equivalents:

| ISO 3166-1 | EU/VAT | |
|---|---|---|
| `GB` | `UK` | United Kingdom |
| `GR` | `EL` | Greece |

Codes are case-insensitive and whitespace-tolerant. An **unrecognised** code
does not raise — it emits an `UnknownCountryWarning` and is ignored. Detection
is otherwise unchanged: every pattern still runs (see
[country-independent detection](#country-independent-detection)):

```python
euredact.redact("Werknemer met BSN 111222333", countries=["ZZ"]).redacted_text
# UnknownCountryWarning: Unknown country code: 'ZZ'. It is ignored; every
# pattern still runs. Available: [...]
# 'Werknemer met BSN [NATIONAL_ID]'
```

This is deliberate. Raising on an unknown locale invites callers to wrap the
call in `try/except` and skip redaction entirely — failing open, with
unredacted PII in the output.

## Country-independent detection

**`countries=[...]` never gates detection.** Every pattern runs on every
document, whatever you pass. The country you declare decides *how a match is
labelled*, never *whether it is found*.

This is the engine's central invariant, enforced by
`tests/test_invariant_generation.py`: no value of `countries=` may change which
spans are detected. A wrong or missing country cannot cause a miss — silent
recall loss is invisible in testing and surfaces in a breach report, whereas a
false positive is recoverable.

It was not always so. `countries=["BE"]` used to make a valid Dutch BSN vanish
entirely, because the Dutch patterns were never run:

```python
euredact.redact("Werknemer met BSN 111222333", countries=["BE"])
# before: 'Werknemer met BSN 111222333'   <- leaked
# now:    'Werknemer met BSN [NATIONAL_ID]'
```

Entities found outside the countries you declared are **flagged, not dropped**:

```python
det = euredact.redact("BSN 111222333", countries=["BE"]).detections[0]
det.out_of_scope   # True — detected, masked, and marked as outside your scope
```

So a Belgian IBAN in a document processed with `countries=["AT"]` is still
detected — cross-border traffic (a foreign invoice in a local file, an employee
paid to a foreign account) does not leak:

```python
euredact.redact("Rekening: BE68 5390 0754 7034", countries=["AT"])
# -> 'Rekening: [BANK_ACCOUNT]'
```

### Which country a value belongs to

Because every pattern runs, the same digits often match several countries'
schemes. Of the national-ID values in our corpus that pass any country's checksum,
34.7% pass more than one country's (32,827 of 94,528), so the digits alone
cannot decide it — the *document* does.

The engine infers the document's countries from entities that carry their
country in the string, then uses that to resolve the ambiguity:

```python
r = euredact.redact("Bereikbaar op telefoon 0612345678, mail jan@test.nl")
r.inferred_countries          # (('NL', 0.98),)
r.detections[0].entity_type   # PHONE

r = euredact.redact("Kontakt: 0612345678, e-mail jens@test.dk")
r.inferred_countries          # (('DK', 0.98),)
r.detections[0].entity_type   # NATIONAL_ID
```

Identical digits, different answer — `0612345678` is both a valid Dutch mobile
number and a valid Danish CPR. Only the surrounding document distinguishes them.

Every inference is auditable: `result.evidence` lists each signal, its weight,
and the span that produced it.

| Signal | Weight (log-odds) | Measured reliability |
|---|---:|---|
| `e164_prefix` | 4.00 (capped) | 41,402 / 41,402 |
| `bic_country` | 4.00 (capped) | 2,588 / 2,588 |
| `email_tld` | 4.00 (capped) | 97,865 / 98,949 |
| `vat_prefix` | 2.84 | 19,022 / 20,136 |
| `iban_prefix` | 1.94 | 110,572 / 126,428 |

Weights are derived from the corpus, not chosen by hand. The IBAN prefix being
weakest is real and worth knowing: a Belgian IBAN in a Dutch invoice is
ordinary, so an account's country is only weak evidence about the document's.

Confidences are per-country and do **not** sum to 1 — document countries are
not mutually exclusive. A Belgian supplier invoicing a German customer is
genuinely both.

International phone numbers are matched by a generic E.164 pattern (`+`
followed by 8-15 digits, any grouping or separators, including `(0)` trunk
prefixes) that runs alongside the per-country patterns.

## BIC detection

BIC is the only bank identifier in the engine with **no check digit** — IBAN
has mod-97, VAT has country-specific checksums. ISO 9362 structure alone
cannot decide a match, because characters 5-6 of ordinary uppercase words are
frequently valid ISO 3166 country codes (`DRINGEND` → `GE`, `HOSPITAL` →
`IT`). Detection is therefore gated:

| Stage | Condition | Result |
|---|---|---|
| Gate 0 | the token also occurs as an ordinary lowercase word in the same document | never emitted |
| Tier 1 | registry hit on the BIC6 institution+country prefix (your registry, or the bundled seed of major banks) | emitted |
| Gate 2 | heading / shouted-word shape | never emitted |
| Tier 2 | `BIC`/`SWIFT` keyword, an IBAN, or a bank block in the enclosing line, record or paragraph | emitted — but a **letters-only** code (`BETALING`, `HOFFMANN`), unless the bundled GLEIF mapping knows the institution, also needs a `BIC`/`SWIFT` label touching it |
| — | none of the above | never emitted |

The context window is the enclosing **line, record or paragraph**, not a
character count — a banking cue often sits several fields away in the same
CSV row.

### Supplying your own BIC registry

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

```python
import euredact

# A path to a newline-delimited file of BICs...
euredact.set_bic_registry("/etc/euredact/swiftref-bics.txt")

# ...an iterable...
euredact.set_bic_registry({"ABNANL2A", "INGBNL2A", "BBRUBE"})

# ...or any membership callable.
euredact.set_bic_registry(lambda bic: bic in my_directory)

# Remove it again:
euredact.set_bic_registry(None)
```

Entries may be full BIC8/BIC11 codes or bare BIC6 prefixes; both are matched,
case-insensitively and ignoring spaces.

The registry is mostly an **accept** signal. A code missing from it falls
through to the context gate and is still detected when banking context is
present — except a letters-only code, the only shape an ordinary word can take,
which then also needs a `BIC`/`SWIFT` label touching it. Context alone used to
admit those, and surnames and words beside an IBAN were masked as `[BIC]`
(rules-engine#57).

## Custom Patterns

Register domain-specific PII patterns at runtime. Custom patterns are detected
alongside built-in patterns and participate in the same deduplication pipeline.

```python
import euredact

# Register patterns
euredact.add_custom_pattern("EMPLOYEE_ID", r"EMP-\d{6}")
euredact.add_custom_pattern("CASE_REF", r"CASE-\d{8}")

# They are detected alongside built-in PII
result = euredact.redact(
    "Employee EMP-123456, email jan@example.com, ref CASE-20260401"
)
print(result.redacted_text)
# "Employee [EMPLOYEE_ID], email [EMAIL], ref [CASE_REF]"

# Check detections
for d in result.detections:
    print(f"  {d.entity_type}: {d.text}")
# EMPLOYEE_ID: EMP-123456
# EMAIL: jan@example.com
# CASE_REF: CASE-20260401
```

### How Custom Patterns Work

- `name` becomes the entity type reported in detections and used in replacement
  tags (e.g. `[EMPLOYEE_ID]`)
- `pattern` is a Python regular expression (same syntax as `re` module)
- Custom patterns are always active regardless of the `countries` parameter
- In overlap resolution, custom patterns have higher priority than built-in
  regex-only patterns but lower priority than built-in patterns with a passing
  checksum validator. A custom pattern with a validator that accepts the match
  ranks with the checksummed patterns; on the same span, the built-in one wins

### Validating Matches

A regex alone often matches too much. Give the pattern a `validator` and the
engine checks every match itself, before overlaps are resolved:

```python
import euredact

# A built-in validator, by name: the same check the engine uses for its own types
euredact.add_custom_pattern("MEMBER_NO", r"\b\d{12}\b", validator="luhn")

# Or your own function: it gets the matched text and returns whether to keep it
def policy_check(value: str) -> bool:
    digits = value.removeprefix("POL-")
    return sum(int(d) * (9 - i) for i, d in enumerate(digits[:8])) % 11 == int(digits[8])

euredact.add_custom_pattern("POLICY_NO", r"\bPOL-\d{9}\b", validator=policy_check)
```

- **A rejected match is not a candidate.** The built-in patterns can still claim
  its span, so a phone number your pattern also matched is masked as `[PHONE]`.
  Filtering the results after `redact()` cannot do that: by then the rejected
  match has already won the span and been masked into `redacted_text`.
- **What the validator sees:** the matched text, as the patterns read it, after
  Unicode NFC and with digits from other scripts as ASCII. A built-in validator
  checks the whole match, so keep a prefix such as `POL-` out of the pattern, or
  write your own function.
- **Built-in names:** the names in `euredact.rules.validators.VALIDATORS`, such as
  `luhn`, `iban`, `bsn`, `vin` and `imei`. They are the same in the TypeScript
  SDK. An unknown name raises `ValueError`; anything that is neither a name nor
  callable raises `TypeError`.
- **A function that raises keeps the match**, and warns once with a
  `RuntimeWarning`. A broken filter must not leave values in the clear.
- **No rescue, no demotion:** a rejected custom match is simply dropped. It does
  not cast the failed-checksum zone a built-in validator's failure does, and no
  label rescues it.

### Gating on a Nearby Label

A broad pattern, such as eight digits for a claim number, also matches every
other eight-digit number. Give it the words that name it, and a match is kept
only when one of them is nearby:

```python
euredact.add_custom_pattern("CLAIM_NO", r"\b\d{8}\b", context=["claim", "schadenummer"])

euredact.redact("Schadenummer: 20260417").redacted_text   # 'Schadenummer: [CLAIM_NO]'
euredact.redact("Order 20260417 shipped.").redacted_text  # 'Order 20260417 shipped.'
```

This is the gate the built-in label-gated patterns use: one of the words within
150 characters of the match, either side, or in the header of the column the
match is in, compared case-insensitively. A word matches inside a longer one
(`claim` in `claim_id`), so prefer words that do not occur in ordinary prose.
An empty list raises `ValueError`. `context` and `validator` can be combined.

### Instance Isolation

Custom patterns registered on the module-level function apply to the shared
singleton. For isolated pattern registrations, use separate `EuRedact` instances:

```python
from euredact import EuRedact

# Instance A detects employee IDs
a = EuRedact()
a.add_custom_pattern("EMPLOYEE_ID", r"EMP-\d{6}")

# Instance B detects case references
b = EuRedact()
b.add_custom_pattern("CASE_REF", r"CASE-\d{8}")

# Each instance only detects its own custom patterns
result_a = a.redact("EMP-123456 CASE-20260401")
result_b = b.redact("EMP-123456 CASE-20260401")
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

EuRedact includes built-in detection for API keys, tokens, and passwords. This is
always active -- no configuration required.

### Known-Prefix Patterns

The following token formats are detected with high confidence based on their
distinctive prefixes:

| Pattern | Description |
|---|---|
| `AKIA...` | AWS Access Key ID |
| `ghp_`, `gho_`, `ghs_`, `github_pat_` | GitHub tokens (PAT, OAuth, app, server) |
| `sk_live_`, `pk_live_`, `sk_test_`, `pk_test_` | Stripe secret and publishable keys |
| `sk-`, `sk-ant-` | OpenAI and Anthropic API keys |
| `xoxb-`, `xoxp-`, `xoxa-`, `xoxs-` | Slack tokens |
| `eyJ...` (3-part base64url) | JWT tokens |
| `SG.` | SendGrid API keys |

```python
result = euredact.redact("My API key is sk-proj-abc123def456ghi789jkl0")
print(result.redacted_text)
# "My API key is [SECRET]"
```

### Entropy-Based Detection

For secrets that don't have a recognizable prefix, EuRedact uses Shannon entropy
analysis. A high-entropy string (32+ characters of alphanumeric/base64 content) is
flagged as `SECRET` when it appears near context keywords like `key`, `token`,
`secret`, `password`, `credential`, `auth`, or `bearer` (including translations in
12 European languages).

```python
result = euredact.redact("The api_key is xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO")
print(result.redacted_text)
# "The api_key is [SECRET]"

# Without a context keyword, the same string is not flagged:
result = euredact.redact("identifier: xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO")
print(result.redacted_text)
# "identifier: xK9mPqR7vLnW2bFjY8cGhT4sDfAeU6iO"  (unchanged)

# Low-entropy strings are also not flagged, even with context:
result = euredact.redact("The password is aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
print(result.redacted_text)
# "The password is aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"  (unchanged)
```

## Country Hints

Two arguments tell the engine about country, and neither restricts what is
looked for:

| Argument | Meaning |
|---|---|
| `countries=[...]` | **Scope.** Resolves ambiguity, and flags anything attributed elsewhere as `out_of_scope`. |
| `country_hint=[...]` | **Prior only.** Resolves ambiguity without narrowing scope or flagging anything. |

```python
# You know this batch is Swedish, but do not want foreign PII marked out of scope:
euredact.redact(text, country_hint=["SE"])

# You want anything non-Swedish flagged for review:
euredact.redact(text, countries=["SE"])
```

Declaring a country helps where a value is genuinely ambiguous and the document
carries no other signal:

```python
euredact.redact("0708787668", country_hint=["SE"]).detections[0]
# PHONE / SE  — without the hint this is a valid Danish CPR and nothing says otherwise
```

`result.detection_mode` reports which happened: `"declared"` if you passed
`countries=`, `"inferred"` otherwise.

Custom patterns are always active regardless of either parameter.

Passing neither is safe, and is the right default for mixed-origin data: the
engine infers what it can and reports it in `result.inferred_countries`. On our
152,300-document corpus, blind detection scores 99.75% precision against 99.89%
with country hints (1.0.0 and 1.1.0) — a 0.14-point gap, down from 3.4 points
before inference.

## Chunked documents

A long document is usually redacted in pieces. Each piece is scanned
independently, so each infers its own country — and a chunk that happens to
contain no IBAN, no `+CC` number and no ccTLD infers nothing at all, even when
page 1 identified the document beyond doubt:

```python
euredact.redact("0612345678")
# -> NATIONAL_ID (DK)   <- a valid Danish CPR, and nothing here says otherwise
```

Pass a `DocumentContext` to carry evidence forward across chunks:

```python
from euredact import DocumentContext

ctx = DocumentContext()
offset = 0
for page in pages:
    result = euredact.redact(page, context=ctx, chunk_offset=offset)
    offset += len(page)

# page 1: "Factuur — IBAN NL91ABNA0417164300, info@example.nl"
# page 7: "0612345678"  -> PHONE (NL)
```

`chunk_offset` rebases spans recorded in the context so they point into the
whole document. Returned detections stay relative to the chunk you passed in.

A context is thread-safe, so chunks may be redacted from several threads with
the same one.
Caching is disabled automatically while one is in use, because the result then
depends on evidence the text alone does not determine.

Reuse a context only for chunks of the **same** document. Sharing one across
unrelated documents mixes their countries together. That cannot hide anything
— the invariant still holds — but it will attribute values to the wrong
national scheme.

## Referential Integrity

When `referential_integrity=True`, each unique PII value is mapped to a consistent
label within the session. The same input always produces the same label:

```python
import euredact

text = "BSN 111222333 en later weer 111222333, IBAN NL91ABNA0417164300."
result = euredact.redact(text, referential_integrity=True)
print(result.redacted_text)
# "BSN NATIONAL_ID_1 en later weer NATIONAL_ID_1, IBAN BANK_ACCOUNT_1."
```

The mapping is scoped to the `EuRedact` instance. The module-level `redact()`
function uses a shared singleton, so labels are consistent across calls within
the same process.

## Reversible tokenization

`tokenize=True` is for text that has to come back. Each value is replaced by a
token that names its type and nothing else, and the result carries the mapping
that turns tokens back into values:

```python
import euredact

prompt = "Write an email to Joren at joren.janssens@euredact.be or call +32 475 12 34 56 about the invoice."
result = euredact.redact(prompt, countries=["BE"], tokenize=True)
print(result.redacted_text)
# "Write an email to Joren at EMAIL_K7Q2 or call PHONE_P4RT about the invoice."
print(result.tokens)
# {'EMAIL_K7Q2': 'joren.janssens@euredact.be', 'PHONE_P4RT': '+32 475 12 34 56'}

reply = call_your_llm(result.redacted_text)   # sees tokens, never the values
print(euredact.restore(reply, result.tokens))
# the reply, with the real address and number back in it
```

The suffixes are random; yours will differ. With the [cloud tier](#cloud-tier)
the name is tokenized too (`PERSON_NAME_W3NB`), since person names have no
shape for the rules tier to match on.

Within one call the same value gets the same token, so a prompt that names
someone twice still reads as one person. Across calls it gets a different
token: nothing is retained on the instance, `result.tokens` is the only copy,
and two tokenized documents never reveal that they share a value. That is the
opposite retention model from `referential_integrity`, which is why the two
cannot be combined. Batch and iterator variants tokenize each text on its own.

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

Pass a secret `token_key` (at least 16 bytes, `str` or `bytes`) with
`tokenize=True`, and each token is derived from it instead of drawn. The same
key, type and value give the same token in every call, process and machine, and
in both SDKs. That lets a tokenized dataset be joined on its tokens, or keep one
stable pseudonym for a person across documents:

```python
import os
import euredact

key = os.environ["EUREDACT_TOKEN_KEY"]            # keep it with your other secrets
a = euredact.redact("Mail jan@example.be", countries=["BE"], tokenize=True, token_key=key)
b = euredact.redact("Reply to jan@example.be", countries=["BE"], tokenize=True, token_key=key)
# Both name the address EMAIL_ plus the same 12 characters. Another key gives an unrelated token.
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

Works in cloud mode: tokens are minted locally, after the response, over the
local spans and the service's. What is sent to the service always carries
`[TYPE]` placeholders, never tokens.

### One person, one id

In cloud mode the service says which person names are the same person:
"Jānis Bērziņš", "Jāņa" and "Bērziņa kungs" in one letter are one person.
Each such span carries the person's number in `detection.entity`. With
`tokenize=True` the person then gets one id, with a lower-case letter per way
of writing the name:

```python
r = euredact.redact("Jānis Bērziņš rakstīja. Jāņa māte zvanīja.",
                    countries=["LV"], mode="cloud", tokenize=True)
r.redacted_text
# 'PERSON_NAME_W3NBa rakstīja. PERSON_NAME_W3NBb māte zvanīja.'
r.tokens
# {'PERSON_NAME_W3NB': 'Jānis Bērziņš', 'PERSON_NAME_W3NBa': 'Jānis Bērziņš',
#  'PERSON_NAME_W3NBb': 'Jāņa'}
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
  tokens label as `Person(entity, name, token)`: the full name without titles, as the service decided
  it, and the person's token without a letter. With a gateway that sends no
  names, or for a person it did not name, a changed sentence gets the fullest
  form the document writes (most words, the first on a tie). Like the token
  mapping, it is personal data; keep it with the mapping, or keep the whole
  result, to restore later.
- **With `token_key`**, the id is derived from the person's first form, so it
  is the same keyed token that form gets on its own, and joins across calls
  when that form comes first. Each form's letters are derived from the form
  too: five lower-case letters instead of a counter. So a token stands for
  the same form in every call, and the `tokens` mappings of several calls (chat
  turns, workflow items) can be merged into one without a token taking two
  values. A person whose first form differs between two calls gets two ids.
  Without a key the letters count `a`, `b`, … and are per call.
- **Only spans the service numbers.** The service numbers `PERSON_NAME` spans
  only. A service that sends no numbers, `mode="rules"`, and every other type
  keep one token per value, without a letter.
- **A long document sent in parts** is numbered over the whole document.
  Each part's answer numbers only its own people, so with `tokenize=True` and
  `group_names=True` the SDK keeps every part's numbers and, once every part is back, sends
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
  text as before 1.2.0, `detection.entity` is `None` on them, and a warning
  says so (a `UserWarning`). Without `tokenize`, or with `group_names` off, no call is made.
- **`detection.entity` comes with the tokens.** It is set only when
  `tokenize` and `group_names` are on, the case where it labels the tokens. Otherwise
  it is `None` on every span, for a short document and a long one alike.
- **Token format.** A person's token ends in lower-case letters: `TYPE_XXXX`
  plus `a`–`z`, then `aa`, `ab`, …, or with a key, `TYPE_` plus 12 characters
  plus five letters. Code that parses tokens should accept it.
  `referential_integrity` is unchanged: it labels each value.
- **How often it joins wrongly.** On a blind gold set the service's joins
  were right 99.5% of the time (precision 0.995) and found 85.8% of the
  same-person pairs (recall 0.858): 7 wrong joins against 1,477 same-person
  pairs. The wrong joins are of two kinds. A bare given name or surname is
  joined to the only full name in the document that contains it, while the
  writer meant someone else: "Özdemir" for an Ayşe Nur Özdemir whose full name
  is never written, joined to the Mehmet Özdemir who is. And namesakes the
  text tells apart by role or context. A missed join only costs a second id;
  a wrong one puts two people under one id.
- **Turning it off.** `group_names=False` gives every exact text its own token, as before
  1.2.0, and ignores `detection.entity`. Use it for legal or audit work, where
  two people under one id is unacceptable and a few unjoined forms are fine,
  or when a downstream expects one token per exact form. It needs
  `tokenize=True`.

## Masking style

By default a value becomes its type, `[EMAIL]`. When people must still
recognise it (a support desk confirming a card, a payslip showing an
account), mask it in place instead:

```python
doc = "IBAN BE68 5390 0754 7034, mail jan@example.be, postcode 1000 Brussel."
euredact.redact(doc, countries=["BE"], mask_style="mask").redacted_text
# 'IBAN **** **** **** ****, mail *****@***.**, postcode ***** Brussel.'
euredact.redact(doc, countries=["BE"], mask_style="partial").redacted_text
# 'IBAN **** **** **** 7034, mail *****@***.**, postcode ***** Brussel.'
euredact.redact(doc, countries=["BE"], replacement=lambda d: f"<{d.entity_type.value.lower()}>").redacted_text
# 'IBAN <bank_account>, mail <email>, postcode <postal_code> Brussel.'
```

- **`"mask"`** masks an identifier in its own format: every letter and digit
  becomes `mask_char` (`"*"` by default; `"█"` works too), spaces and punctuation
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
  text, and overrides `mask_style`. Its results are never cached, since it may
  not be deterministic.
- **Not reversible.** These cannot be combined with `tokenize` or
  `referential_integrity`, and `restore()` does not apply. `detections` still
  carries every value and offset.
- **Cloud mode** applies the style to the result. The text sent to the
  service is masked with labels as always.
- Set a default with `EuRedact(mask_style=..., mask_char=..., replacement=...)`;
  a per-call value overrides each.

## Allowlist

Values a caller declares are not PII to them — their own organisation's name,
their own addresses. Set it per call, on the instance, or both; the two merge:

```python
import euredact

sdk = euredact.EuRedact(allowlist=["ACME NV", "info@acme.be"])

text = "ACME NV: mail info@acme.be or jan@acme.be about IBAN NL91 ABNA 0417 1643 00."
print(sdk.redact(text, countries=["NL"]).redacted_text)
# "ACME NV: mail info@acme.be or [EMAIL] about IBAN [BANK_ACCOUNT]."

print(sdk.redact(text, countries=["NL"], allowlist=["jan@acme.be"]).redacted_text)
# "ACME NV: mail info@acme.be or jan@acme.be about IBAN [BANK_ACCOUNT]."
```

Matching is whole-span and case-insensitive. A bare string
(`allowlist="ACME NV"`) raises `TypeError` rather than being iterated into
single letters that exempt nothing. Works in cloud mode — including on types
only the model finds, such as `ORGANISATION_NAME` — and together with
`tokenize`.

**Inside a longer cloud span.** The model's spans are not shaped like values:
it may return `ACME NV Brussel` or `Praktijk Dr. Peeters` as one
`ORGANISATION_NAME`. An allowlisted value is never masked, so it is cut out of
a cloud span that contains it as a whole word, and the rest of the span stays
masked under its type: `ACME NV [ORGANISATION_NAME] betaalt.` The cut is in
`exempted` with `rule_kind` `"value"`. Rules detections keep whole-span
matching, and `allowlist_domains` is unaffected.

### Spacing and punctuation

For **structured identifiers** separators are presentational, so an allowlisted
value matches however the document writes it:

```python
sdk = euredact.EuRedact(allowlist=["NL91ABNA0417164300"])
sdk.redact("Pay to NL91 ABNA 0417 1643 00.", countries=["NL"]).redacted_text
# 'Pay to NL91 ABNA 0417 1643 00.'   — exempt, despite the spacing
```

Applies to `BANK_ACCOUNT`, `BIC`, `CREDIT_CARD`, `PHONE`, `VAT`, `NATIONAL_ID`,
`SSN`, `TAX_ID`, `PASSPORT`, `DRIVERS_LICENSE`, `RESIDENCE_PERMIT`,
`HEALTH_INSURANCE`, `CHAMBER_OF_COMMERCE`, `IMEI` and `VIN`. It widens the
*spelling*, never the *scope*: a different account is still redacted.

Free-text types (`EMAIL`, `PERSON_NAME`, `ORGANISATION_NAME`, …) stay literal,
because folding would exempt values you never listed —
`jan.devries@acme.be` and `jandevries@acme.be` are different mailboxes at most
providers, and `ACME NV` folded would also match `ACMENV`. Case still does not
matter, so list a company's legal spellings if they vary:
`["ACME NV", "ACME N.V."]`.

### Exempting a whole domain

Enumerating every mailbox does not scale — a new hire's address is redacted in
your own documents until someone updates the list. `allowlist_domains` takes
the domain instead:

```python
sdk = euredact.EuRedact(allowlist_domains=["acme.be"])
sdk.redact("Mail jan@acme.be or piet@acme.be", countries=["NL"]).redacted_text
# 'Mail jan@acme.be or piet@acme.be'
```

It applies to `EMAIL` and `URL` only and covers subdomains (`mail.acme.be`).
The match is on a label boundary, so `acme.be` does **not** exempt
`evilacme.be`. Entries may be written `acme.be`, `@acme.be` or `.acme.be`.

Entries are literal: `*@*` is not a wildcard. For a range or a shape that
cannot be listed value by value, use `allow_patterns`, regular expressions that a
detection's **whole** text must match:

```python
euredact.redact("Bel +32 2 555 1234 (centrale) of +32 470 12 34 56.",
                countries=["BE"], allow_patterns=[r"\+32 2 555 \d{4}"]).redacted_text
# 'Bel +32 2 555 1234 (centrale) of [PHONE].'
```

Allow patterns and `exclude_types` are the options that turn redaction *off*, so an
over-broad one fails toward under-redaction, and silently: `.*@.*` would
disable e-mail redaction entirely. Write them as narrowly as the range they
name, anchor nothing yourself (the whole detection must match), and check
`exempted`, where each kept detection is listed with `rule_kind` `"pattern"`. A
pattern is screened for catastrophic backtracking, as a custom pattern is.
A domain rule cannot be widened that way: it structurally cannot match a
person's name or an IBAN.

### What was exempted

Every exemption is reported, so a document that keeps a direct identifier can be
audited rather than taken on trust:

```python
r = euredact.redact("Mail jan@acme.be", countries=["NL"], allowlist_domains=["acme.be"])
for e in r.exempted:
    print(e.entity_type, e.text, e.rule, e.rule_kind)
# EntityType.EMAIL jan@acme.be acme.be domain
```

`Exemption` carries `entity_type`, `start`, `end`, `text`, the `rule` that
matched as you wrote it, and `rule_kind` (`"value"`, `"domain"`, `"pattern"` or `"type"`). An exempted
span is absent from `detections`, so `exempted` is the only record that it was
found at all.

## Excluding entity types

A deployment whose taxonomy is narrower than euRedact's can switch whole types
off instead of filtering every result itself. Excluded types are neither in
`detections` nor masked:

```python
r = euredact.redact("Mail anna@acme.be or call +32 470 12 34 56.",
                    countries=["BE"], exclude_types=["PHONE"])
r.redacted_text
# 'Mail [EMAIL] or call +32 470 12 34 56.'
for e in r.exempted:
    print(e.entity_type, e.text, e.rule, e.rule_kind)
# EntityType.PHONE +32 470 12 34 56 PHONE type
```

Set it once for a deployment with `EuRedact(exclude_types=[...])`; a per-call
list is merged with it.

- **Nothing is excluded by default.** Every type is detected and redacted
  unless you name it.
- **Names are checked.** Built-in names are case-insensitive, and legacy names
  resolve (`IBAN` is `BANK_ACCOUNT`, `CREDENTIAL` is `SECRET`). A registered
  custom pattern's name works too, spelled as it was registered. An unknown name
  raises `ValueError`, so a typo
  cannot silently switch nothing off.
- **It applies to each span's final type.** In
  `NHS Number: 5556953627` the digits also pass the Austrian SVNr check.
  Excluding `HEALTH_INSURANCE` leaves them in the text; it does not let them
  be masked as an `SSN` instead.
- **Every excluded detection is recorded** in `result.exempted`, with
  `rule_kind="type"` and the type's name as `rule`, so an audit can see what
  was deliberately left in.
- **In `mode="cloud"`** an excluded rules type is still masked in the text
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

There is no `include_types`, and that is deliberate.

An include list ("mask only `EMAIL` and `PHONE`") decides what to leave in the
text **by omission**. Every type not on the list stays in clear, and that
includes every type a later release adds. When euRedact learns a new national
identifier, a caller with an include list would not get it masked. Nothing
would tell them: the output would look redacted, and the new identifier would
be readable in it until someone noticed and updated the list. An upgrade, which
should only ever mask more, would become a possible leak.

`exclude_types` fails the other way. A type it does not name is masked, so a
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
    |                          via MultiPatternMatcher (Aho-Corasick optional)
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
    |               or labels
    v
RedactResult
```

The engine is **thread-safe**: a `threading.Lock` guards country loading and
custom-pattern registration, and all detection state is local to each `detect()`
call. `Detection` objects are frozen dataclasses and can be safely shared across
threads.

Registering a pattern while other threads are detecting is safe too:
`add_custom_pattern` builds a whole new scan plan and publishes it in one
assignment, so a scan in flight keeps using the plan it started with and sees
the pattern set as of either before or after the registration — never a mixture.
It will not observe the new pattern until it next calls `detect()`.

Two caveats that are about *sharing*, not locking:

- **Referential integrity is per instance.** Labels (`EMAIL_1`, …) come from a
  mapper owned by the `EuRedact` instance, so every caller of the module-level
  `euredact.redact()` shares one namespace. A label appearing in two documents
  tells you they contain the same underlying value. Give each tenant its own
  `EuRedact()` instance.
- **The mapper is never evicted**, because evicting would give a previously seen
  value a second label. It grows until you call `clear()`, which is the right
  thing to do between workloads in a long-running process.

### Suppression Zones

When a regex matches a pattern that has a checksum validator but the checksum
fails, the matched span becomes a "suppression zone". It acts on candidates
without a validator of their own, in two ways:

- **A strict part of the zone, of any type, is dropped.** It is a fragment of
  the rejected identifier, not a separate value. `BE71 0012 3456 7890` matches
  the Belgian IBAN regex but fails mod-97; without the zone, `BE71` could come
  back as a licence plate and `0012 3456` as a phone number. The invalid IBAN is
  not reported either.
- **A candidate of the same type inside the zone is demoted** to tier −1 (below),
  not removed: it can still claim characters that nothing else wants.

### Deduplication Priority

When multiple patterns match overlapping spans, the engine resolves conflicts
using a priority system:

| Tier | What |
|---:|---|
| 3 | **Validated** — a checksum validator passes *and* the document corroborates its country |
| 2 | **Custom patterns** registered via `add_custom_pattern()` |
| 1 | **Regex-only**, and validated patterns whose country the document does not corroborate |
| 0 | **Postal codes** — a bare digit run, the weakest evidence in the engine |
| -1 | **Demoted** — a validator-less match inside a failed checksum of *its own type* |

Within a tier, ranking is: longer span, then stronger country evidence, then
whether the country was declared. **Span length outranks country** deliberately:
preferring the declared country over the longest match truncates entities — with
`countries=["BE"]` the Belgian phone pattern claimed 11 of the 14 characters of
`06 12 34 56 78` and left three digits exposed. Country can change *which*
country is attributed, never *what* is masked.

Two tiers are less obvious than they look:

- **A passing checksum does not automatically win.** A weak checksum fits by
  luck — a mod-11 scheme accepts a random number about one time in eleven — so a
  validated candidate from a country the document shows no trace of drops to
  tier 1. Entities that carry their own country vouch for themselves (an IBAN
  emits evidence for its own country), so a foreign IBAN in a domestic invoice
  keeps tier 3.
- **A failed checksum never deletes a competing reading of the same value.** It
  demotes rather than removes, and only candidates of *the same entity type*: it
  is evidence against that type, not against the span. Deleting instead removed
  454 detections across the corpus, of which 454 overlapped real labelled PII.
  The one removal is a strict fragment of the rejected value (see
  [Suppression Zones](#suppression-zones)).

## Adding a New Country

Each country is a single Python file in `src/euredact/rules/countries/`. The
registry discovers new countries automatically -- no manual registration required.

1. Create a file, e.g. `src/euredact/rules/countries/gr.py`.
2. Define a `CountryConfig` subclass with patterns:

```python
"""Greece (GR) PII patterns."""

from euredact.rules.countries._base import CountryConfig, PatternDef
from euredact.types import EntityType


class GRConfig(CountryConfig):
    def __post_init__(self) -> None:
        self.code = "GR"
        self.name = "Greece"
        self.patterns = [
            PatternDef(
                entity_type=EntityType.NATIONAL_ID,
                pattern=r"\b[A-Z]{2}[0-9]{6}\b",
                validator=None,
                description="Greek national ID (example)",
            ),
        ]
```

That is all. The `CountryRegistry` scans the `countries/` package at startup and
picks up any module that defines a `CountryConfig` subclass with a non-empty
`code`. Files prefixed with `_` (like `_base.py` and `_shared.py`) receive
special treatment and are not treated as standalone countries.

Each `PatternDef` can specify:
- `entity_type` -- which `EntityType` this pattern detects
- `pattern` -- a regular expression
- `validator` -- an optional named validator (e.g. `"bsn"`, `"luhn"`, `"iban"`)
- `context_keywords` -- proximity keywords that boost confidence
- `requires_context` -- if `True`, the match is discarded without a nearby keyword

## Performance

Measured on one core (Apple Silicon M3 Pro, CPython 3.12.13), all 31 countries
loaded, `detect_dates=True`, cache off, over two cohorts sampled evenly from the
corpus: 3,000 distinct short records (~190 chars) and 611 distinct real
documents (~3,450 chars).

**Median** per document, 10th–90th percentile in brackets:

| Input | Pure Python | Aho-Corasick | With `[fast]` |
|---|---:|---:|---:|
| Short record (~190 chars) | 1,612 µs <br><sub>1,072 – 2,417</sub> | 1,507 µs <br><sub>956 – 2,293</sub> | **1,141 µs — 876/s** <br><sub>599 – 1,958</sub> |
| Real document (~3,450 chars) | 18.88 ms <br><sub>15.28 – 25.54</sub> | 15.95 ms <br><sub>12.51 – 22.70</sub> | **9.36 ms — 107/s** <br><sub>6.22 – 15.83</sub> |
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

With `[fast]`, the RE2 prefilter's DFA may also take up to 64 MB per process:
about 100 MB peak in all after 3,250 documents, against 43 MB before
(rules-engine#176). It is a ceiling, filled as texts need states.

The spread matters more than the median: **cost tracks identifier density, not
length.** The long cohort's documents are all about the same length, and on
`[fast]` their 10th–90th percentile still spans 6.2–15.8 ms. A profile shows why — the dominant cost is not the
pattern scan but the cue and suppressor checks that run per candidate match, so
a document dense in identifiers pays for every one of them. Quote a figure for
*your* documents, not this table.

Making `\b` catch identifiers glued to a non-ASCII letter costs something, but
only where it must: next to a digit the ASCII reading alone is exactly
equivalent, so one lookaround replaces a three-way alternation, and plain `\b`
stays everywhere else. 0.3.3 applied the union to all 303 patterns and was
1.8×/2.8× slower for it.

```bash
pip install euredact[fast]
```

The `fast` extra installs two optional accelerators. Neither changes what is
detected — both are covered by `tests/test_scan_path_parity.py`, which runs
every available scan path against the plain-Python one and requires them to
agree:

- **`google-re2`** builds a prefilter over every pattern it can express (345 of
  373). One DFA pass per 1 KB window reports which patterns match anywhere in
  it — for the corpus's short records a median of 99 of the 345 — and only
  those are then run.
  A pattern RE2 rejects only for a lookaround is prefiltered by the same pattern
  with its lookarounds removed, a superset that can never skip a real match.
  The rest, chiefly the `SECRET` rules and patterns that can match further than
  the window overlap, always run.

  Asking the question per window matters: over a long document nearly every
  pattern matches *somewhere*, so a whole-document prefilter stops filtering
  (2.48× on a short record, decaying to 1.11× at 12 KB).

- **`pyahocorasick`** indexes patterns that begin with a literal and runs them
  only near a prefix hit. Used when `google-re2` is unavailable.

Detection cost is dominated by how much prose surrounds the PII, not by
document size alone: the same engine runs 1.4× faster on dense records and
~3× faster on prose-heavy documents where whole windows can be skipped.

The TypeScript SDK needs no such extra — V8's regex engine has literal
prefilters CPython lacks: on the same documents it runs about 2–3× faster than
the accelerated Python path (1.8× on short records, 2.7× on dense documents, in
the table above).

## Versioning

The installed version is `euredact.__version__` (`"1.1.0"`). From 1.0.0 the public API follows Semantic Versioning: within 1.x nothing in it
is removed, renamed or changed in meaning. It covers:

- the exported functions, classes and options, result fields, `EntityType`
  names and error classes;
- the placeholder formats: `[TYPE]` by default, `TYPE_N` with `referential_integrity=True`
  (one value keeps its *N* until `clear()`), and `TYPE_XXXX` with `tokenize=True`
  (four characters from `BCDFGHJKLMNPQRSTVWXZ23456789`, what `restore()` reads);
  cloud mode always sends the service `[TYPE]`;
- the country codes: ISO 3166-1 alpha-2, with `UK` and `EL` for `GB` and `GR`
  (`available_countries()`).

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

Apache 2.0
