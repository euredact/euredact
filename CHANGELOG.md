# Changelog

All notable changes to **both** SDKs in this repository — `euredact` on PyPI
(`euredact-python/`) and `euredact` on npm (`euredact-ts/`) — are recorded here.
The two ship from one tag and always carry the same version number.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**How to read this file.** Every entry is one scannable line under one of the
six Keep a Changelog types — `Added`, `Changed`, `Deprecated`, `Removed`,
`Fixed`, `Security`. Two further blocks appear where a release needs them and
are not change types: `Known issues` and `Notes`. An entry that applies to only
one SDK is marked *(Python only)* or *(TypeScript only)*; everything else landed
in both, because cross-SDK parity is tested rather than assumed.

**Where the reasoning lives.** This file answers *what changed*. The per-package
changelogs answer *why*, at length — the measurement that motivated a fix, the
false positives a wider pattern cost, the alternative that was rejected:

- [`euredact-python/CHANGELOG.md`](euredact-python/CHANGELOG.md)
- [`euredact-ts/CHANGELOG.md`](euredact-ts/CHANGELOG.md)

Both are kept; this file does not replace them. A behavioural entry here almost
always corresponds to a case in [`conformance/vectors.json`](conformance/vectors.json),
which both test suites run.

## [Unreleased]

### Changed
- `mask_style` / `maskStyle` `"mask"` and `"partial"` keep the format only of an identifier (card, account, IBAN, phone, ID, tax, VAT, passport, licence, permit, insurance and company numbers, internal IDs, IMEI, VIN), and `"partial"` its last four. Every other value, a name, an e-mail address, a postcode, a custom type, is a fixed shape that tells nothing of its length: `*****`, or `*****@***.**`. `"partial"` made "Bas Verhoeven" `*** *****even`. *(rules-engine#293)*
- Cloud mode, `CloudClient` and batches accept a request without a country. Cloud mode and batches run the local pass on every country's patterns and send the countries it inferred from the original text (at most 16, strongest first), or none if it inferred none, for the service to infer its own; inferred countries carry `"countries_inferred": true`; `CloudClient` alone sends none. A country the caller gives always wins; 17 still raise. The result's inferred countries are the SDK's own, or the service's `inferred_countries` when the SDK's pass found none and so sent none (rules-engine#295); a `CloudClient` result carries the service's. Needs the gateway change euredact-inference#469/#470; today's gateway answers 422 to a request without a country, raised as `CloudError`. *(rules-engine#279)*

### Fixed
- `restore` finds tokens in any case (`person_name_k7q2a`), and a person's id followed by form letters the tokens do not have (`PERSON_NAME_K7Q2z`, a letter a model changed) becomes the person's full name; the id's value was put back with the letter glued on ("Bas Verhoevenz"). *(rules-engine#295)*
- `review.flags` in cloud mode, split documents and batches covers every type redacted in the result: the service's flags plus those of the types the local rules masked before the call, which the service saw only as placeholders and never flagged (an IBAN gave `flags: []`). *(rules-engine#297)*

## [1.2.0] - 2026-12-09

### Added

- Cloud mode takes several countries (`countries=["NL", "BE"]`, at most 16): masked locally for all of them and sent as `countries`; batch documents too. It needed exactly one. *(rules-engine#209)*
- `EuRedact(cloud_client=...)` / `new EuRedact({ cloudClient })`: cloud mode sends through the instance's own client instead of the one `configure()` set, so one process can serve several accounts. *(rules-engine#242)*
- `configure(client=...)` / `configure({ client })`, or `EUREDACT_CLIENT`: names the integration calling the cloud service and its version (`n8n/0.1.0`; names for euredact's own integrations are reserved in the READMEs), sent as the `X-Euredact-Client` header. Every cloud request also names the SDK and its version in `X-Euredact-SDK` (`euredact-python/1.2.0`, `euredact-js/1.2.0`). *(rules-engine#235)*
- Keyed tokens: `tokenize=True` with a secret `token_key` (`tokenKey`) gives the same token for the same value in every call and in both SDKs (`TYPE_` plus 12 characters, HMAC-SHA256); without a key tokens stay random per call. *(rules-engine#210)*
- `add_custom_pattern` / `addCustomPattern` take a `validator`: a built-in validator's name (`"luhn"`, `"iban"`, ...) or a function of the matched text. The engine filters the custom matches itself, before overlaps are resolved, so a rejected match leaves its span to the built-in patterns. A function that raises keeps the match and warns once. *(rules-engine#216)*
- `Detection.rule` names the rule behind a rules detection: the pattern's description, `Custom pattern NAME`, or a structural detector, noting a retype or a rescue by its label. It reads the same in both SDKs: the TypeScript patterns now carry the Python descriptions, checked against `conformance/pattern_descriptions.json`. *(rules-engine#222)*
- `allow_patterns` / `allowPatterns`: regular expressions; a detection whose whole text matches one is left in the text and reported in `exempted` with `rule_kind` `"pattern"`. For ranges the literal allowlist cannot list, such as a company's own switchboard numbers. *(rules-engine#221)*
- `add_custom_pattern(..., context=[...])` / `addCustomPattern(..., { context })`: a custom pattern can be gated on a nearby label, as the built-in label-gated patterns are, so a broad pattern (`\b\d{8}\b` for a claim number) keeps only labelled matches. *(rules-engine#219)*
- `remove_custom_pattern(name)` / `removeCustomPattern(name)` and `custom_patterns()` / `customPatterns()`: drop a custom pattern, and list what is registered (`CustomPattern`), without building a new instance. *(rules-engine#223)*
- `mask_style` / `maskStyle` (`"label"`, `"mask"`, `"partial"`), `mask_char` / `maskChar` and `replacement`: mask a value in place (`**** **** **** ****`), show the last four of a long one (`**** **** **** 7034`), or write your own replacement, per call or as an instance default. Not combinable with `tokenize` or `referential_integrity`. *(rules-engine#218)*
- One person, one token: in cloud mode, person-name spans the service marks as one person carry `Detection.entity` (with `tokenize` only), and `tokenize` gives them one id with a letter per surface form (`PERSON_NAME_K7Q2a`, `PERSON_NAME_K7Q2b`). **Token format:** such tokens end in a lower-case letter; `result.tokens` also maps the bare id. A document sent in parts is numbered over the whole document by the new gateway call `POST /v1/people/group` (names and each part's person numbers, not billed; the service keeps each part's grouping and joins the parts, rules-engine#247), with the names alone for a gateway that refuses the part numbers, and exact-text tokens with a warning when the call fails. `restore(text, result)` puts back one name per person, the full name without titles, in sentences the reply changed, and each exact form elsewhere; the names come from the service in the new `result.people` (rules-engine#248). `restore(text, tokens)` is unchanged. `group_names=False` / `groupNames: false` turns it off (precision 0.995, recall 0.858 on a blind gold set). A service that sends no entity numbers, rules mode and every other type are unchanged. *(rules-engine#233)*

### Changed

- Python SDK: requires Python 3.11 or later; 3.10 reached its end of life in October 2026. On 3.10, pip keeps installing 1.1.x. *(rules-engine#208)*
- The bundled BIC list follows GLEIF's November 2026 mapping: 10,362 prefixes, 19 added and 37 removed. Letters-only codes GLEIF dropped are masked behind a `BIC`/`SWIFT` label only, like any unlisted bank. *(rules-engine#228)*

### Fixed

- Cloud mode's `review.uncertain` leaves out allowlisted values and excluded types, as the detections do. *(rules-engine#203)*
- Two capitals and five digits outside Norway's issued plate series (`AM 40217`, `ID 40217`) are INTERNAL_ID, not LICENSE_PLATE; behind a plate label they remain a plate. *(rules-engine#258)*
- A Spanish plate with a no-break space, narrow no-break space or tab between its digits and letters is masked; it was left in clear. *(rules-engine#257)*
- A cloud answer without its list of entities (an empty object, an HTML page answered with 200, a truncated body) raises `CloudError` instead of counting as nothing found; a batch document with such a result is a `malformed_result` error. *(rules-engine#246)*
- TypeScript only: the same detections as the Python SDK next to non-ASCII letters. Its ASCII-only `\b` found word boundaries inside words (a VIN in `VERLÄNGERUNGSVERFAHREN`, a plate in `DOWÓDCA 114`) and missed labels starting with one (`Ärendenummer`, `Částka`); an ordinary non-Latin-1 word after `=` was a SECRET. *(rules-engine#224)*
- Greek and Cypriot identifiers behind their labels are masked: the Greek identity card, plates in Greek capitals, passport, driving licence, ΕΦΚΑ/ΙΚΑ number and a postal code behind `ΤΚ`; the Cypriot identity card and social-insurance number. An AMKA with a failing check digit behind its label is NATIONAL_ID, and a Cypriot TIC behind `TIC:` is TAX_ID under `countries=["CY"]`. *(rules-engine#236)*
- A Polish account number (NRB) grouped with no-break spaces, narrow no-break spaces, tabs or other spaces but a line break is one BANK_ACCOUNT; two of its groups were masked as a phone and the rest left readable. *(rules-engine#202)*
- A Greek landline written with a five-digit area code and a space (`26510 74219`) is masked as PHONE; it was left in clear, or only its second half masked as a postal code. *(rules-engine#239)*
- Greek and Cypriot documents: a mobile grouped 4+6 is PHONE (was SSN); the Cypriot TIC behind its tax label is TAX_ID; customer codes, employer register, unemployment card, asset and bar numbers behind their Greek labels are INTERNAL_ID; drug and lab values before a unit, doses in IU, Windows event numbers and ticket numbers are no longer masked; an IP address on an auth log line is IP_ADDRESS, not SECRET. *(rules-engine#238)*
- The visible end of a VIN or a card number behind its label is masked: `VIN ending 4471`, `VIN (last six): 4K2287`, `card ending 4417`, `Visa se terminant par 9082`, `Kreditkarte (Visa, endend auf 4471)`, `Visa **** 4419`, and a masked card number on its own (`**** **** **** 0947`, `6759 ****** 4412`); they were left in clear. A connector without a VIN or card label (`order ending 4417`) is not masked. *(rules-engine#212)*
- Card numbers in shapes the pattern did not know are masked: Discover (`6011 4511 5447 9629`), Mastercard's 2-series in its printed groups (compact, it is also every reference starting with a 2023–2027 date, so it needs a card label; rules-engine#237), an Amex printed 4-4-4-3 (`3707-2435-1841-108`), and a 12–19-digit number that passes Luhn behind a card label (`Kartennummer: 3714496359590`, `PAN … 4539148802195`). A number after `Carte Vitale`, `e-card`, a loyalty or SIM card, or with an account or order word in between is not a card. A label still does not rescue a failed check digit. *(rules-engine#213)*
- UK licence plates (`GU92 KPD`; the compact `GU92KPD` behind a label) and Irish plates (`211-D-34872`, `08-KY-1234`) are masked; neither country had a plate pattern. *(rules-engine#214)*

## [1.1.0] - 2026-11-21

### Added

- Cloud mode splits a document over the input cap into overlapping parts at paragraph and sentence boundaries, sends them and merges the answers into one result; `chunking="off"` keeps the old `TooLargeError`. New `CloudInfo.chunks`; usage summed over the parts; a failed part fails the call. *(rules-engine#183)*
- Cloud confidence: `Detection.score` and a `confidence` label (high, medium, low) on each cloud span, and `RedactResult.review` (score, recommended, basis, flags, uncertain spans), from a model that ships a calibration; `None` from older services. *(rules-engine#178)*

### Changed

- Supported Node.js is the maintained LTS lines, 22, 24 and 26: `engines` is `>=22.0.0` (was `>=16.0.0`, with 18 failing in CI since October), CI tests all three, and the package is published from 26, the Active LTS. *(TypeScript only)* *(rules-engine#172)*

### Fixed

- `Batches` threw `crypto is not defined` on runtimes without a global `crypto` (Node 18 in 1.0.0); it now uses the same Idempotency-Key helper as `CloudClient`. *(TypeScript only)* *(rules-engine#196)*
- French and Luxembourg VAT numbers in their printed digit grouping (`FR 47 512 084 937`, `LU 27 384 916`) are masked whole; they were left in clear or partly masked as another type. *(rules-engine#193)*
- Danish licence plates written `AA 12 345` are masked without a keyword nearby, so a plate in ordinary prose (`Bilen, RB 01 440, …`) is no longer left in clear; `Reg. nr.` with a space is a label. *(rules-engine#192)*
- Danish: a CPR number after a case label (`Sag:`, `Ref.`), in a file name, or spaced after `Vedr.` is masked; `Passet nr.` and `pas, nr.` label a passport; `dagen` after a phone number is no longer read as a duration. *(rules-engine#195)*
- Danish: a spaced CPR number and a NemKonto reg.nr. + kontonr. are masked whole; `DK-2100` keeps its prefix inside the postcode; passport and kørekort numbers get their own types; 8-digit order, customer and case numbers behind a Danish label, and year-prefixed case numbers (`2026-014482`, once a Greek landline), are no longer phones. *(rules-engine#188)*
- A cloud job that failed after the synchronous window was polled until the 900 s deadline and reported as a timeout; the gateway's `inference failed` answer now raises the new `InferenceFailedError` at once, with the job id and reason, and is never retried. *(rules-engine#184)*
- Python `[fast]` was slower than no accelerator in 1.0.0: the RE2 prefilter lost its digit boundaries and ran out of DFA memory. Both are fixed (the prefilter may use up to 64 MB); `[fast]` is back to 0.90 ms per short record and 22.6 ms per dense document, from 1.55 and 33.0. *(Python only)* *(rules-engine#176)*
- 1.0.0 was slower on identifier-dense text: a currency check and the context windows are cheaper again, 8.5 ms per dense document from 11.2 (0.8.0: 7.5). *(TypeScript only)* *(rules-engine#176)*
- The README's performance tables say they were measured at 0.4.0, with the change since on the same inputs; the TypeScript SDK is about 2–3× faster than Python `[fast]`, not 6–7×. *(rules-engine#176)*
- A lone surrogate in the text (from `json.loads` of a `"\ud800"` escape) raised `UnicodeEncodeError` with the default cache in Python, and in TypeScript was answered with the cached result of the same text with U+FFFD. *(rules-engine#175)*
- `tokenize` with the default cache answered a repeated text with the same tokens and kept the token-to-value mapping in the result cache. A tokenized call no longer uses the cache. *(rules-engine#177)*

## [1.0.0] - 2026-11-14

### Added

- Versioning: from 1.0.0 the API follows Semantic Versioning (nothing public is removed or renamed within 1.x; detection changes are not breaking and are always listed), with minor releases quarterly and patch releases for leaks whenever needed. See the README's Versioning section.

- `InsufficientCreditsError`: a cloud call on an account whose Budget and extra volume are spent (HTTP 402) raises it at once, never retried, with `balance`, `required`, `shortfall`, `prompt_tokens` and `max_response_tokens` (`promptTokens`, `maxResponseTokens` in TypeScript) from the service's detail. It is a `CloudError`, which a 402 raised before. *(rules-engine#145)*
- `Credits.budget` and `Credits.extra`: what the balance is made of, this period's Budget (`granted`, `remaining`, `expires_at`) and prepaid extra volume (`remaining`, `next_expiry`, `expiring_next`); TypeScript spells them `expiresAt`, `nextExpiry`, `expiringNext`. The Budget is used first. Both are `None` (`null`) when the service sends none. *(rules-engine#146)*

### Changed

- Documentation: the README's Versioning section defines the 1.x public API, including the placeholder formats (`[TYPE]`, `TYPE_N`, `TYPE_XXXX`) and the country codes, says a detection change is never breaking, and lists the supported versions (1.0.x current, 0.x unsupported, the previous minor gets leak fixes for three months). *(rules-engine#168)*
- `LEGACY_TYPE_ALIASES`, `canonical_type` and `CountryEvidence` are exported at the top level, as they were in TypeScript; `Credits.budget` and `Credits.extra` are keyword-only; the package is marked Production/Stable and lists Python 3.14. *(Python only)* *(rules-engine#159)*
- CommonJS consumers get their own type declarations (TypeScript refused the ESM ones with TS1479), and `ApiClientOptions` is exported. *(TypeScript only)* *(rules-engine#159)*
- `RedactResult.degraded` is documented as reserved: always false in 1.x. *(rules-engine#159)*
- The bundled BIC6 list is the October 2026 GLEIF BIC-to-LEI mapping (10,380 prefixes; 35 added, 37 removed): a letters-only code of a newly listed bank beside an IBAN (`OPENDEFF`, `REVOATWW`) is masked without a BIC label. *(rules-engine#161)*

### Removed

- The reserved `coref` / `coref_model` parameters, the empty `coref` extra and the unimplemented `euredact.coref` module. *(Python only)* *(rules-engine#159)*
- `COUNTRY_CONFIGS`, `getBicRegistry`, `SEED_BIC6_PREFIXES` and the `PatternDef` / `CountryConfig` types from the entry point: undocumented internals, and emptying the mutable `COUNTRY_CONFIGS` switched detection off. *(TypeScript only)* *(rules-engine#159)*

### Fixed

- A value at the start of a line was dropped when the line before ended in context a suppressor reads (`Termin 19.10.` then the postcode `04-002`): Python's `$` also matches before a final newline. The patterns end in `\Z`, as TypeScript's `$` already behaved. *(Python only)* *(rules-engine#166)*
- With `[fast]` installed (google-re2), values written with Unicode spaces were left in the text: a French phone grouped with no-break spaces (`06\u00a012\u00a034\u00a056\u00a078`), an IBAN grouped the same way. The re2 prefilter read `\s`, `\d`, `\w` and `\b` as ASCII and skipped patterns Python would have matched; it now reads the text folded to ASCII stand-ins chosen by Python's own character classes, and matches exactly what the pure-Python install does. *(Python only)* *(rules-engine#150)*
- Digits in other scripts (full-width `０６１２３４５６７８`, Arabic-Indic, Devanagari, …) are read as ASCII digits, one character for one; a phone written in full-width digits was cut in two (Python) or left whole (TypeScript). Masks over text whose NFC form has the same length but different characters (a composition and an expansion) landed one character off. A detection's `text` is now what the document says at its offsets, full-width digits and decomposed accents included; it was the normalised form. *(rules-engine#150)*
- Text dense with phone numbers took quadratic time: 117 KB took 115 s, now 3 s, with identical output. *(rules-engine#150)*
- The result cache answered an NFC spelling of a document with the result of its NFD spelling, handed out its stored result (a caller emptying `detections` emptied them for later calls) and kept results across a new BIC registry. `referential_integrity` labels could be shared by two values under `aredact` / `aredact_batch` *(Python only)*. *(rules-engine#150)*
- Allowlist separator folding applied to every type instead of the identifier types only. Valid identifiers were rejected: a Portuguese NIF of a non-resident (prefix 45), a Czech birth number before 1986 with check digit 0, an omocodic Italian codice fiscale. *(rules-engine#150)*
- The TypeScript SDK and the Python one now detect the same spans on Unicode text: social handles ending in an accented letter or written in another script (`@José` was cut to `[SOCIAL_HANDLE]é`, `@Ελένη` missed), dates with `maj` (Danish, Swedish, Norwegian, Slovene, Croatian), an e-mail with a non-ASCII top-level domain (masked all but its last letter in TypeScript, not detected in Python, now not detected in either), and context windows measured in code points (an emoji counted twice in TypeScript). A custom pattern that can match empty text no longer hangs the TypeScript SDK on text with an emoji. The French passport pattern in Python uses the shared passport labels, as TypeScript did ("document de voyage"). *(rules-engine#151)*
- Values a suppressor dropped although its stated condition did not hold, each left in the text with nothing reported: a number next to `=` without a number on the other side (`BSN=111222333`), a `-` bullet, a spaced dash or a slash between two phone numbers; a phone or postcode beside a word starting or ending in `Kn`/`Ft` on the next line (`Knud`, `Kraft`); a number before an initial (`M. de Vries`); a national number behind a passport label (now `PASSPORT`); a number after a compound ending in `lid` or `punt`; a phone in a CSV field after a number; a card number followed by its expiry (eight of its digits were a phone); a passphrase of words under a password key; a postcode after a surname ending in `no` or `az` (`Bruno`, `Díaz`) or with an inner capital (`McCarthy`); a checksum-valid IBAN after "invoice" and a national number after `#`; an international phone with a glued extension. A BIC registry that throws now leaves the BIC masked, with a warning, and a URL's domain for `allowlist_domains` is its host, not what follows an `@` in its query. *(rules-engine#152)*
- With `[fast]` installed, threads making their first call at the same time printed re2 "Error parsing … invalid perl operator" lines to stderr (hundreds per process start under load). Detections were unaffected. The module-level instance is built once, re2 is never handed a lookaround, and its builds no longer interleave. *(Python only)* *(rules-engine#157)*
- With `[fast]`, values separated by a vertical tab (Word line breaks after text extraction) were left in the text, a lone surrogate raised `UnicodeEncodeError`, and a custom pattern with a negated class could be skipped. *(Python only)* *(rules-engine#159)*
- After an astral character that NFC rewrites (U+2F800, U+1D15E), every later mask was shifted and left characters in the clear; emoji before a `password:` key or after a postcode hid the key or the street, because two windows were still measured in UTF-16 units; a repeated document took quadratic time. *(TypeScript only)* *(rules-engine#159)*
- An amount with a no-break space before its currency was redacted (`0471234567\u00a0EUR`); one value spelled two ways (NFD and NFC, full-width digits) got two `referential_integrity` labels and escaped the allowlist; a detection ending at the end of a decomposed text left its accent outside the mask. *(rules-engine#159)*
- A 402 whose `detail` is a sentence keeps it as `detail.message` (Python raised `AttributeError`); the line memos no longer keep the last document after the call; a URL's host for `allowlist_domains` is read the same in both SDKs, and `https://evil.com\@euredact.be/` is `evil.com`; a cached result's evidence is the caller's own (TypeScript); an e-mail domain with `_` is detected and `st` is a unit in TypeScript, as in Python. *(rules-engine#159)*
- The unknown-country warning said only the shared patterns ran; every pattern runs. `NotConfiguredError` no longer suggests that setting `EUREDACT_API_KEY` alone configures the cloud tier. *(rules-engine#159)*

## [0.8.0] - 2026-10-31

### Added

- `EntityType.LOCATION`: a city, town, village, commune or district the document links to a person, returned by the cloud model from gen 13 on. It was masked before, as a plain string, but could not be named in `exclude_types` (it raised as unknown) or compared against the enum. *(rules-engine#134)*

### Changed

- Documentation: the open-source SDK is named **euRedact Core** and the cloud tier **euRedact Cloud**, in the READMEs and the package descriptions. The package names (`euredact` on PyPI and npm) and the imports are unchanged. *(rules-engine#135)*
- Documentation: the rule engine emits 29 types, not 30. `OTHER` is listed apart, as the cloud client's fallback for a label it does not know, and the package READMEs list `PERSON_NAME` and `ADDRESS` with the cloud types. *(rules-engine#124)*

### Fixed

- Overlapping cloud spans are masked as one region under one placeholder. From gen 14 the model gives one stretch of text more than one type; excluding one type (`exclude_types=["ORGANISATION_NAME"]`) now leaves text another enabled type covers masked, and where a non-sensitive type covers the same text as `MEDICAL_CONDITION`, `SENSITIVE_ATTRIBUTE` or `BIOMETRIC_REF`, the placeholder names the non-sensitive type. Before, a span starting inside another was masked from where the first ended, which split one value over two placeholders and labelled it by list order. Shared cases in `conformance/cloud_overlap.json`. *(rules-engine#139)*
- Service logs are no longer over-redacted: a number followed by `bytes` is no `PHONE`; the loopback and unspecified addresses (`127.0.0.0/8`, `0.0.0.0`, `::1`, `::`) are no `IP_ADDRESS` / `IPV6_ADDRESS`; and a value assigned to a key (`key='value'`, `"key": "value"`, `Key: value`) is a `SECRET` only when the key (a subscript too: `config['api_key']`) or the line before the value names a credential, not when a credential word appears anywhere within 150 characters. A `[TYPE]` placeholder is no context keyword, so on text masked once `[SECRET]` no longer makes the values near it secrets (the gateway's second pass typed names, customer ids and whole JSON log lines `SECRET`). *(rules-engine#136)*
- A UK Unique Taxpayer Reference behind its label (`UTR:`, `self_assessment_utr`, `Unique Taxpayer Reference`) is `TAX_ID`, ten digits with or without the space after the fifth, with a passing check digit or without. *(rules-engine#137)*
- An IBAN wrapped over a line break between its groups, with or without indentation, is one `BANK_ACCOUNT`; the second line was left visible, part of it as a `PHONE`. *(rules-engine#138)*
- In cloud mode an allowlisted value inside a longer span the cloud tier returned (`ACME NV` in `ACME NV Brussel`) was masked with it: the allowlist matched whole spans only. It is now cut out of the span, the rest stays masked under the span's type, and the cut is recorded in `exempted`. Rules detections keep whole-span matching. *(rules-engine#141)*

## [0.7.1] - 2026-10-29

### Added

- `exclude_types` / `excludeTypes`: entity types neither reported nor masked, per call or for every call on an `EuRedact` instance. Nothing is excluded by default; names are case-insensitive, legacy names resolve, and an unknown name raises. Each excluded detection is recorded in `result.exempted` with `rule_kind` `"type"`. In cloud mode an excluded rules type is still masked in the text sent to the service. *(rules-engine#125)*

### Fixed

- Dates of birth and passport numbers in tables were missed when the table had a rule row (`|---|`, `----+----`) or a data row without a date above them, which the header search took for the header; a passport under a `Passport` / `Paspoort` / `Reisepass` column needed a label beside it. Rule rows are skipped, a header has no cell with four digits or more, and a column header is context for every label-gated type. `ur.` (Polish, born) is a birth label. The gateway's 0.6.0 rules pass masked these by accident and would leak them once upgraded. *(rules-engine#130)*
- Non-personal values in IT, HR and medical documents are no longer masked (rules-engine#126, measured on the IT-250, HR-200 and MED-200 benchmark sets): dates in a table whose column names them (`von`, `bis`, `last_day`) as `DOB`, and dates after a birth word inside a longer one (`signée le`, `Newborn`); quotes, brackets, `${VAR}` references, identifiers and hyphenated compounds as `SECRET`, and no span runs across a `[TYPE]` placeholder; builds, durations, counts, process ids, ports, id fields, references, years in ranges and lab ranges as `POSTAL_CODE`; network addresses with a prefix, documentation addresses and version numbers as `IP_ADDRESS`; asset tags and form numbers numbered from 0, algorithm names and law citations as plates; words without a digit as `PASSPORT`; a dotted date and a form's specimen („Muster“) as `NATIONAL_ID`; placeholder values (`XX0000000`, `999 999 9999`) as any type. A quoted secret is what the quotes hold. Portuguese plates match their real formats anywhere and any three pairs only behind a plate label, and a UK sort code behind its label is `BANK_ACCOUNT` on a pattern of its own. *(rules-engine#126)*

## [0.7.0] - 2026-10-26

### Added

- Per-type corpus results under the API's type names (`make eval RESULTS=docs/corpus-results` writes `docs/corpus-results.json` and `.md`): support, hits, mistyped, partial, misses, recall, detections, false positives and precision for every type, in both country modes, with the category-to-type mapping, the conditions behind each figure and the corpus composition computed from the data. The regression records are excluded from the figures and reported as pass/fail. The scorer now locates a labelled value at every occurrence that stands on its own and lies inside no other labelled value: a correct detection of a repeat no longer counts as a false positive (56 per mode), a value left readable at a later occurrence is no longer scored as recalled, and a postal code whose first occurrence sits inside an ID, phone or IBAN is judged where it actually stands (24 more hits). *(rules-engine#109)*
- Both SDKs cover everything an API key can do: cloud results carry `cloud` (job id, model version, `usage` with its reasons, and what the model could not place); an idempotency key on the top-level cloud call; `Account` (summary, credits, credit history, usage, usage by key, keys, revoke a key), `Jobs.retrieve`, `Batches.list` and the batch cost fields; `NotFoundError`, `ResultExpiredError` and `RateLimitedError`. *(rules-engine#89)*
- Regression records for the corpus (`euredact-python/tests/regression_corpus.py`, `make regression-corpus`): 372 records over the layouts of #82, #90, #91, #93, #94, #100-#103, #105, #106, #110 and #111, which the generated corpus did not contain, with values that must stay unmasked beside those that must be masked. `make check` runs them as a gate; written into `EUREDACT_CORPUS` they reach `sweep`, `parity` and `eval`. *(rules-engine#82, #90, #91, #93, #94)*
- Batches for the cloud tier: `create()` masks locally and uploads only masked text, keeping originals in a private local batch file; `results()` maps the answers back from it after a hash check, once, then wipes the originals. Both SDKs share the file format. `custom_id`s are checked against the gateway's character rule before any document is masked. Batches need retention on the workspace: without it `create()` raises `CloudError` 403 (`retention_required`) before anything is uploaded; `AccountSummary.batches_available` says so beforehand. *(rules-engine#84, #88)*
- About 10,400 BIC6 prefixes for the 31 supported countries from the GLEIF BIC-to-LEI mapping (developed by SWIFT, redistributable under the BIC/LEI Mapping Table License Agreement; notice in `NOTICE`), with `scripts/refresh_bic_registry.py` to regenerate them. *(rules-engine#57)*

- Polish identity card (dowód osobisty, with its check digit) as `NATIONAL_ID`, REGON (9 or 14 digits, mod-11) as `CHAMBER_OF_COMMERCE`, and the driving-licence number and document number as `DRIVERS_LICENSE`, each behind its label; beside a passport mention they no longer come out as `[PASSPORT]`. *(rules-engine#75, #76, #77)*

### Changed

- **Breaking:** every credential is reported as `SECRET`, and `EntityType.CREDENTIAL` is now an alias whose value is `"SECRET"`: the cloud model's `CREDENTIAL` maps to it, and `CREDENTIAL` remains only as a legacy alias. *(rules-engine#111)*
- **Breaking:** the Irish PPSN and the Austrian SVNr are `SSN`, not `NATIONAL_ID`, as the canon defines them (both countries have no separate national ID). *(rules-engine#111)*
- **Breaking, cloud tier (private alpha):** a span the cloud model found reports no `confidence` (`None` / `null`) instead of an invented `"high"`; filtering on `"high"` keeps checksum-backed rules detections only. *(rules-engine#108)*
- A daily-quota `429` raises `QuotaExceededError` at once instead of after every retry; the edge's rate-limit `429` is still retried and then raises `RateLimitedError`, a subclass. *(rules-engine#89)*
- The Python engine is about a quarter faster on long documents: the label lookup that ranks candidates is read once per offset and skipped in one search where no label exists; output unchanged. *(Python only)* *(rules-engine#79)*
- A pattern RE2 rejects only for a lookaround keeps the RE2 prefilter through a lookaround-free superset; patterns outside it fall from 35 to 23. *(Python only)* *(rules-engine#72)*

- A label touching a value rescues a failed checksum on a label-gated pattern too (`Numer dowodu osobistego ABA912345`), as it already did on the others. *(rules-engine#75)*

### Fixed

- Without `countries`, a UK NHS number behind its label (`NHS Number: 5556953627`) was typed as an Austrian `NATIONAL_ID` (then `SSN`), because its digits also pass the Austrian SVNr check; the label now decides, and it is `HEALTH_INSURANCE`. *(rules-engine#118)*
- A date of birth or death with the month as a word (`Geburtsdatum: 4. März 1948`, `Date of birth: 2 January 1943`, `Né le 4 février 1948`) was not detected; behind its label it is now `DOB` / `DATE_OF_DEATH`. *(rules-engine#115)*
- On text already masked — what the gateway's rules pass reads — a date before a masked birth date (`valable jusqu'au 14/06/2029, né le [DOB]`), or after a `[DOB]` placeholder, was typed `DOB`; a placeholder is now read as the masked date it is. *(rules-engine#111)*
- The year of a written birth date before 1950 (`Geburtsdatum: 21. Januar 1944`) was masked as `POSTAL_CODE`; a number after a letter prefix that is no postal country prefix (`K-40817`, `#LX-20419`, `B-51823`) or glued to a reference (`CPS-HR-2026-019`) is no longer a postcode. *(rules-engine#111)*
- More numbers that are no postcode are no longer masked as `POSTAL_CODE`: a year beside a placeholder (`2013 — [POSTAL_CODE]`) or after a comma in prose (`infarction, 2016`), a thousands group (`£28,750,000`), a head count (`Employees: 214`), a standard (`ISO/IEC 27001`), a model number (`OptiPlex 7090`), the middle of a reference (`L-2025-HD-0412`). `8 déc. 2025` is a date; `020 - 638 4455` is one phone number; a collar number is an `INTERNAL_ID`; a `label : value` line is not read as a table header, which typed a passport's issue date `DOB`. *(rules-engine#111)*
- IMEI and VIN behind their label were missed in forms the patterns did not cover: a 14-digit IMEI, a 16-digit IMEISV, an IMEI with a bad check digit, a lower-case VIN and a VIN written in its three sections. *(rules-engine#110)*
- Healthcare-provider numbers (Dutch BIG, German LANR and BSNR, UK GMC, French RPPS and ADELI, Polish PWZ) are `HEALTHCARE_PROVIDER` behind their label; they were missed, or typed `PHONE` or a foreign `NATIONAL_ID`. The Dutch BSN label no longer reads "BSNR" as itself, and "Rentenversicherungsnummer" is no longer read as an amount label ("Rent"). *(rules-engine#111)*
- A Polish military booklet number with the usual two-letter series (`EL 0473218`, `EL0473218`, `seria MS nr 6620419`) was split as `PHONE` or not masked; it is one `INTERNAL_ID` like the three-letter form. *(rules-engine#102)*
- A Polish case reference (`WSO-II.6151.4471.2025`) had its digits masked as `MAC_ADDRESS` and its office prefix left readable; behind its label it is one `INTERNAL_ID`, and a dotted MAC glued to a longer reference is no longer a MAC. *(rules-engine#105)*
- A card number is no longer carved out of a longer run of digit groups, such as a Polish account number whose checksum fails (`37 1020 [CREDIT_CARD] 4471`). *(rules-engine#106)*
- Polish event dates after "z dnia", "dnia" or "w dniu" were masked as `NATIONAL_ID` (the Spanish `DNI` label matched "dnia"), and a call-up date as `DOB` ("DOB" matched inside "dobrowolnej"); neither is masked now, and real birth dates still are. *(rules-engine#100)*
- A date-time stamp was cut and masked as `PHONE` (`07.10.2026 08:42` → `[PHONE]:42`); it is left alone. *(rules-engine#101)*
- A Polish military booklet number (`MON 0451287`) had its digits masked as `PHONE` and its series left readable; it is one `INTERNAL_ID` behind its label. *(rules-engine#102)*
- A Polish visa sticker or residence card number (`naklejka wizowa nr PL0458821`, `karta pobytu CUKR nr RS1871139`) was not masked; it is `RESIDENCE_PERMIT`. *(rules-engine#103)*
- A Polish domestic account number (NRB, the IBAN without `PL`) was not detected, and an 8-digit fragment of it was masked as `PHONE`; it is now `BANK_ACCOUNT`, spaced or compact, validated by the IBAN check digits. *(rules-engine#93)*
- A Polish NIP in the grouping used for natural persons (`XXX-XX-XX-XXX`) was not detected; it is now `TAX_ID`, like the company grouping. *(rules-engine#94)*
- A Swiss AVS/AHV number with a bad check digit was left in the clear even behind its own label (`Numéro AVS`, `AHV-Nr.`, `n° AVS`); the label, or `AVS`/`AHV` nearby for the dotted form, now masks it as `NATIONAL_ID`. *(rules-engine#82)*
- A Polish KRS number was masked as `PHONE`; behind its `KRS` label it is now `CHAMBER_OF_COMMERCE`. *(rules-engine#90)*
- A phone number or identifier at the end of a line was left unmasked when the next line began with a list bullet or a Markdown rule (`- `, `* `, `---`): the math-context check read the bullet as a minus sign across the line break. *(rules-engine#91)*
- A licence plate was matched inside a reference joined by `/`, `.`, `_` or `+`, or after `#`/`№`/`n°` (`Ref #FR-S2-2026-009182`, `FR-S2/2026`); a plate must now be a token of its own, unless a plate cue is nearby. *(rules-engine#81)*
- A Luxembourg matricule grouped other than compact or fully spaced was half-masked, or not at all, leaving the birth date readable: `19710314 12345` and `1971 0314 123 45` are now one `NATIONAL_ID`. *(rules-engine#49)*
- German phone numbers with trailing two-digit groups were cut short (`+49 170 1234567 85 21` left `85 21` readable), and a prefix set off by ` / ` was not detected at all. *(rules-engine#51)*
- A postal code with a two-letter country prefix (`CH-8004 Zürich`, `DE-10115 Berlin`, `NL-1012 LG Amsterdam`) was not masked: the prefix was read as a reference tag. References such as `IR-43433` and `PV-2026-LU-09143` stay unmasked. *(rules-engine#58)*
- A place name with a non-ASCII letter (`Zürich`) did not count as one in the address-structure check. *(TypeScript only)* *(rules-engine#58)*
- A UK National Insurance number (NINO) is typed `SSN`, as the canon defaults it, instead of `NATIONAL_ID`; the placeholder changes, the masked characters do not. *(rules-engine#47)*
- A licence plate was cut out of a longer hyphen-joined reference (`TF-284-KL-00874` → `[LICENSE_PLATE]-00874`); a plate candidate glued to more of the token by a hyphen is no longer a plate. *(rules-engine#50)*
- A residence-permit number behind a permit label (`Aufenthaltstitel Nr.:`, `Verblijfsvergunning`, `Titre de séjour`, …) is typed `RESIDENCE_PERMIT` instead of the `NATIONAL_ID`, `PASSPORT` or `PHONE` pattern that happened to fit it; a Spanish NIE stays `NATIONAL_ID`. *(rules-engine#53)*
- Every date in a document took its type from whichever date label the document carried (an admission date as `DATE_OF_DEATH`, a death date as `DOB`, an invoice date as `DOB`); a `DOB` or `DATE_OF_DEATH` keyword now counts only as the date's own label, or as its column header in a table. *(rules-engine#52)*
- An insurance claim number behind its label (`Schadeclaim 2026-0412`, `numéro de sinistre`, `claim number`) was masked as a Cypriot `PHONE`; it is now `INTERNAL_ID`, like `Dossiernummer`. *(rules-engine#54)*
- Surnames and ALL-CAPS words near an IBAN were masked as `[BIC]` (`Dr. Joëlle NGUYEN-[BIC]`, `BETALING`); a letters-only code that misses the registry now needs a `BIC`/`SWIFT` label, unless the bundled GLEIF mapping knows the institution, and a hyphen-joined token or one after a personal title is never a BIC. *(rules-engine#57)*
- A phone number followed by a date took the date's day (`[PHONE].03.2024`); the Austrian grouped phone pattern no longer ends on the start of a date or time. *(rules-engine#60)*
- Token suffixes could contain `A`, `E`, `U` and `Y`, against the documented "no vowels" (`POSTAL_CODE_KENE`); the alphabet is now `BCDFGHJKLMNPQRSTVWXZ23456789`. *(rules-engine#55)*
- The package can be bundled for a browser: `node:crypto` is no longer imported outside a platform module, and the `browser` field selects a Web-Crypto build. *(TypeScript only)* *(rules-engine#56)*

### Security

- **Breaking:** the cloud base URL must use TLS: a non-`https` URL (from `configure`, `EUREDACT_BASE_URL` or a hand-built config) now raises instead of sending the API key and text over plain HTTP; `http://` stays allowed to `localhost`, `127.0.0.1` and `::1`. *(rules-engine#86)*

## [0.6.0] - 2026-10-05

### Added

- This file: a root changelog covering both SDKs, strictly categorised, with SDK-specific entries marked.
- `What \`countries\` actually controls` in both package READMEs — the parameter scores and attributes, it does not decide what is found, shown with output from all four call shapes.
- `Batch processing and concurrency` in both package READMEs, covering `redact_batch` / `aredact_batch` / `redact_iter` and why the TypeScript batch is synchronous.
- `What leaves your machine` in both package READMEs: in `mode="cloud"` the rules engine runs locally first and only the masked text is sent; names, diagnoses and whatever the rules miss still travel. *(rules-engine#28)*
- `Keeping identifiers local`: the `tokenize` → model → `restore` composition, including the part it cannot do.
- `tests/test_changelog.py`, which holds this file to its declared vocabulary. *(Python only)*
- Separator tolerance in 22 VAT patterns, so the spaced form printed on invoices is recognised.
- `tests/test_idempotence.py` — redaction over already-redacted text is a no-op on its own markers. *(Python only)*
- `DOB_CONTEXT`, one shared birth-date keyword list covering all 31 countries, replacing two divergent copies. *(rules-engine#38)*
- `tests/test_dob_context.py`, which asserts the substring screen that keeps a short keyword from hiding inside an unrelated word. *(Python only)*
- 45 conformance vectors closing gaps where a change was pinned in fewer countries than it touched: one per changed VAT pattern, one per country whose birth-date keyword had none, the Belgian and French national passport patterns, and the account-run guard. *(rules-engine#44)*
- `TestNoDateBearingValidatorAcceptsAnImpossibleDate`, a property over the whole validator table; it found three more validators with the `#37` defect. *(Python only)* *(rules-engine#44)*

### Changed

- **Breaking, cloud tier (private alpha):** `mode="cloud"` is local-first. The SDK runs the rules engine on the caller's machine and sends only the `[TYPE]`-masked text; it used to send the whole document. Needs a service that answers with spans relative to the text it received (euredact-inference#14). *(rules-engine#28)*
- Cloud results are assembled locally: the service's spans are mapped from the masked text back onto the original and merged with the local detections, so `detections` index the caller's document and carry the local pass's country attribution, `inferred_countries` and `evidence`. *(rules-engine#28)*
- A service span that does not match the text that was sent raises `CloudError` on every cloud call, not only under `tokenize` or an allowlist. *(rules-engine#28)*
- Custom patterns apply in cloud mode: they run in the local pass and are masked before the request. *(rules-engine#28)*
- `tokenize` and the allowlists never change what is sent: the wire always carries `[TYPE]` placeholders, and an allowlisted value is masked in the request and restored in the result. *(rules-engine#28)*

### Removed

- `rules_only` / `rulesOnly` on `CloudClient.redact()` and in the request body. It had no surface on `redact()`, and from a local-first client the rules have already run. *(rules-engine#28)*

### Fixed

- A stale duplicate `## Performance` section in the TypeScript README quoted 0.02 ms latency and an 86 KB package; both were wrong. Removed, with the measured figures (150 kB tarball) kept in the real section. *(TypeScript only)*
- A space inside a VAT number made it `PHONE`: `ATU 36438508` was typed `PHONE` with `ATU` left in the clear, because no VAT pattern tolerated the separator and Denmark's eight-digit phone shape did. *(rules-engine#30)*
- The tail of a hyphenated case reference was masked as a postal code — `PV-2026-LU-09143` became `PV-2026-LU-[POSTAL_CODE]`. *(rules-engine#31)*
- One address in a document made every later four-digit year a postal code, including law citations and CV date ranges. *(rules-engine#32)*
- The engine's own `[POSTAL_CODE]` marker was detected as `SECRET` on a second pass, corrupting the first pass's output. *(rules-engine#33)*
- A Czech mobile number could be typed `NATIONAL_ID` at `confidence="high"`: the birth-number validator checked mod 11 but never the date, so an impossible month was accepted. 284 per corpus pass, the largest single false-positive bucket in the evaluation. *(rules-engine#37)*
- **DOB recall 62.8% -> 100.0% in all 31 countries.** 33,441 birth dates were unmasked because the context list covered seven languages of thirty-one; per-country recall was bimodal, eleven countries at exactly 100% against twenty at 42-51%. DOB false positives did not move. *(rules-engine#38)*
- An assigned secret's span swallowed the sentence's full stop, and with it the type: `credentials. Reisepass: CA1234567.` reported `SECRET 'CA1234567.'` instead of a `PASSPORT`. *(rules-engine#35)*
- Postal codes were unmasked in five countries: a missing inflection in France and Belgium, a missing generic label in Iceland, Norway and Sweden, and — in Norway, Denmark and Finland — a suppressor whose identifier cue matched the postal label itself, so the pattern was dead behind `postnummer:`. Recall 98.07% → 99.99%. *(rules-engine#41)*
- A Handelsregister number's court suffix was left outside the span, so the output read `[CHAMBER_OF_COMMERCE] B`. German recall 77.18% → 100.00%. *(rules-engine#42)*
- `polish_pesel`, `romanian_cnp` and `slovenian_emso` accepted an impossible birth date, so a phone-shaped run could be typed `NATIONAL_ID` at high confidence. *(rules-engine#43)*

## [0.5.1] - 2026-09-25

### Added

- Passport detection in all 31 supported countries rather than four, behind one shared multilingual label set, so a foreign passport in a German, Polish or Greek document is recognised.

### Fixed

- A German tax identifier was left in the clear under its own official label: `Steuerliche Identifikationsnummer` was longer than the cue window and read as no label at all.
- `Exemption` is exported from the package root; `from euredact import Exemption` previously raised. *(Python only)*
- `make sweep` and `make parity` refuse to run on an incomplete corpus instead of silently sampling a different population. *(Python only)*

## [0.5.0] - 2026-09-24

### Added

- Reversible tokenization: `redact(text, tokenize=True)` / `redact(text, { tokenize: true })` and `restore()`, so a prompt sent to a model can come back with the real values restored.
- Allowlist: values that are never redacted, settable per call and per instance.
- The allowlist reports what it exempted, matches structured identifiers across differences in spacing, and can take a whole domain.
- Conformance vectors can carry per-call options and an expected redacted output.

### Changed

- `make eval` measures whole-identifier masking, so a partially masked value no longer scores as a hit. *(Python only)*

### Fixed

- An apostrophe in an email local part left the prefix unmasked.
- Compressed IPv6 addresses were only half masked.
- A parenthesised international phone number swallowed the closing bracket.
- A capitalised heading word was masked as a German ID card.
- `referential_integrity=True` / `referentialIntegrity: true` no longer returns a cached bracketed result from an earlier unlabelled call.
- Cloud detections landed on the wrong characters after an emoji, because service offsets are code points and JavaScript slices UTF-16 units. *(TypeScript only)*
- Both SDKs now share one evaluation definition, so a reported score means the same thing in each.

## [0.4.0] - 2026-08-31

### Added

- `euredact.configure(api_key=..., base_url=...)` / `configure({ apiKey, baseUrl })`, reading `EUREDACT_API_KEY` and `EUREDACT_BASE_URL` so a key never has to be written into source.
- `CloudClient` and an async client, retrying with full jitter, obeying `Retry-After`, and sending an `Idempotency-Key` per document.
- `TooLargeError` (413, permanent — the service refuses oversized input rather than chunking), plus quota and authentication errors.
- Nine cloud-only entity types matching the canon the service is trained against, including `ORGANISATION_NAME`, `JOB_TITLE` and `MEDICAL_CONDITION`.
- `redactAsync(text, options)` and `EuRedact#redactAsync`. *(TypeScript only)*
- `canonicalType(name)`, mirroring `EntityType._missing_` in Python. *(TypeScript only)*

### Changed

- `EntityType.NAME` is now a legacy alias of `EntityType.PERSON_NAME`.
- Options the cloud service cannot honour now raise rather than being ignored — multiple `countries`, `country_hint`, `context`/`chunk_offset`, `referential_integrity`. Silently dropping one would be under-redaction wearing a plausible face.

### Removed

- `euredact.cloud.hasher` and `euredact.cloud.shuffler`, both empty stubs. *(Python only)*

### Fixed

- `redact(mode="cloud")` silently returned rules-only output instead of reaching the service.

### Known issues

- One cross-SDK type disagreement, visible only at full-corpus scale.

### Notes

- The cloud tier needs a global `fetch`, so Node 18 or newer. *(TypeScript only)*

## [0.3.9] - 2026-08-11

### Added

- `make parity` compares detected types, not just masked characters — the only check that could see the two engines disagreeing on a type.
- Cue targets for `HEALTHCARE_PROVIDER`, `BANK_ACCOUNT`, `PASSPORT` and `SECRET`.
- 20 new shared conformance vectors (127 → 147).

### Changed

- Re-typing and rescuing are no longer the same set of types.
- `NATIONAL_ID` is retypable only at country score 0, so a label can overrule a checksum that passed by luck but never a domestic identifier.

### Fixed

- The cue table held an abbreviation and not the word it abbreviates.
- `Sozialversicherungsnummer:` was in the cue table the whole time and could not be reached, because the label was longer than the window.
- The two SDKs filed the same value under different types.
- A four-digit run became a `POSTAL_CODE` as soon as any real postal code established the country.
- A label ending in more than one mark now reaches its value.

## [0.3.8] - 2026-08-11

### Added

- `EntityType.INTERNAL_ID`.
- `Detection.confidence` is now meaningful: it records how the type was arrived at.

### Changed

- `suppress_phone_after_id_label` and its untyped label table are gone; those labels are typed cue entries that relabel rather than delete.
- Cue boundaries are written `(?<![A-Za-z0-9_])` rather than `\b`, because JavaScript's `\b` is ASCII-only and would never match a Greek or Cyrillic label.

### Fixed

- An explicit identifier label no longer loses to the phone pattern.
- A labelled identifier that fails its checksum is masked instead of dropped.
- `ΑΦΜ` reaches `TAX_ID` rather than being read as a national identity number.

## [0.3.7] - 2026-07-31

### Changed

- The BIC context window no longer walks the whole document per candidate.
- Redaction no longer rebuilds the whole document once per detection.
- The fragment check uses a binary search plus a running maximum instead of a linear walk.
- The cache key no longer copies the entire input into a formatted string before hashing it.
- Both publish jobs run in a `release` environment, so shipping to PyPI and npm waits on that environment's reviewers. *(Python only)*
- The npm upgrade inside the publish job is pinned to an exact version rather than floating. *(Python only)*

### Security

- Two patterns could be made to backtrack quadratically (ReDoS).
- A pattern registered during detection could silently drop PII.
- The custom-pattern ReDoS screen only recognised one spelling of the dangerous construct.
- Cache keys used a non-cryptographic hash. *(TypeScript only)*
- The result cache was bounded by entry count rather than by size, so a few large documents could exhaust memory.
- The referential-integrity mapping is documented as unevicted and shared.
- VIN validation is now an explicit shape-only decision rather than dead check-digit code.
- The maintainer's home directory is no longer hardcoded in committed files; the corpus path comes from `EUREDACT_CORPUS`.

## [0.3.6] - 2026-07-30

### Fixed

- Ticket and incident numbers were masked as postal codes.
- A currency amount ending a clause was masked as a postal code. *(Python only)*
- `desember` was missing from the month list, so Norwegian December dates were not recognised.
- Crypto tickers were masked as licence plates.
- API endpoints, hostnames and LDAP names were masked as secrets.
- `SECRET` no longer claims an email address.

## [0.3.5] - 2026-07-30

### Added

- 25 shared conformance vectors covering every fix in this release (68 → 93), run by both runtimes.
- `tests/metrics.py` gains `--engine python|typescript|both` and `--per-file`.

### Fixed

- Every Latvian phone number was suppressed.
- Spanish numbers grouped 3-2-2-2 matched no pattern at all.
- A generic secret claimed spans belonging to specific types.
- A four-digit year inside a date was masked as a postal code.
- Money amounts were read as Spanish licence plates.
- Timestamps, ordinary words and cloud region names were reported as secrets.
- A dotted quad was reported as a German tax number.
- Year ranges and decimal tails were reported as phone numbers.
- Belgian enterprise numbers were missed when introduced by the registry's own name.
- A label touching a value now outranks a checksum.
- A value filling an entire field of a delimited row now counts as context.

## [0.3.4] - 2026-07-30

### Added

- `tests/metrics.py`. *(Python only)*

### Changed

- Recovered the latency 0.3.3 gave away, without giving back its recall.

### Fixed

- Social handles containing a non-ASCII letter were masked only up to it.
- German social-security numbers were left unredacted whenever the document used the abbreviation `SVNR`.

## [0.3.3] - 2026-07-29

### Added

- `make check` and `make verify`. *(Python only)*

### Fixed

- A shorter validated match could re-cut a longer one and leak the remainder.
- `countries` could change which spans were **found**, not just how they were labelled.
- A bare string for `countries` silently discarded every detection.
- The generic phone pattern claimed fragments of rejected identifiers.
- Identifiers glued to a non-ASCII letter were missed. *(Python only)*
- `DocumentContext.evidence` was a method while `.size` was a getter. *(TypeScript only)*

### Known issues

- A checksum-invalid identifier occupying a span no other detector claims can still be reported under the wrong type.

## [0.3.2] - 2026-07-29

### Added

- Country inference, so a document with no declared country is still attributed.
- `DocumentContext`, carrying evidence across the chunks of one document.
- `RedactResult.inferred_countries` / `inferredCountries` — `(country, confidence)` pairs, strongest first.
- `RedactResult.evidence` — every signal behind the inference, with the span that produced it.
- `RedactResult.detection_mode` / `detectionMode` — `"declared"` or `"inferred"`.
- `Detection.country_confidence` / `countryConfidence` — how strongly the document supports the attributed country, in [0, 1].
- `Detection.out_of_scope` / `outOfScope` — attributed outside the declared `countries`.
- `country_hint` / `countryHint` on every entry point: a prior that resolves ambiguity **without** narrowing scope or flagging anything out of scope.
- RE2 scan prefilter, via `pip install euredact[fast]`. *(Python only)*

### Changed

- `countries=` no longer gates detection — it scores it. A value is found regardless and the declared countries decide attribution.
- Failed-checksum spans no longer delete overlapping detections.
- Suppression runs only on candidates that win their span.

### Fixed

- A failed checksum no longer demotes unrelated entity types on the same span.
- A passing checksum from an uncorroborated country no longer outranks everything.
- Deduplication no longer truncates an entity to honour the declared country. *(TypeScript only)*

### Security

- Installing the optional `fast` extra disabled private-key redaction.
- `tests/test_scan_path_parity.py` runs **both** scan paths in one process and compares them, so an optional extra can no longer change behaviour.

## [0.3.1] - 2026-07-27

### Added

- Shared conformance suite, run by both SDKs.

### Fixed

- German licence plates are validated against the district-code list.
- German `LICENSE_PLATE` matched standards codes and document references.

## [0.3.0] - 2026-07-27

### Added

- A bundled seed list of BIC6 institution+country prefixes for major European banks, compiled from publicly published bank data.
- `euredact.set_bic_registry()` / `setBicRegistry()` — install a BIC registry consulted ahead of the bundled prefixes.

### Changed

- **BREAKING** `IBAN` is renamed to the canonical `BANK_ACCOUNT`.
- `validate_bic()` / `validateBic()` requires a real ISO 3166-1 alpha-2 code at positions 5–6; `ISO_3166_ALPHA2` is exported.
- The IBAN length table is hoisted to `IBAN_LENGTHS` and drives the country-independent IBAN pattern, pinning each country's exact length.
- `POSTAL_CODE` resolves **last** in overlap deduplication, so it can only claim spans no structured detector wanted.
- Some spans are now relabelled rather than newly masked, because a checksum-validated detector reclaims them from a weaker one. *(Python only)*

### Fixed

- BIC no longer matches ordinary ALL-CAPS words.
- Bare four-digit postal codes no longer shred longer identifiers.
- International phone numbers were missed in 11 countries.
- IBANs were gated by `countries`.
- `countries=["GB"]` raised `ValueError` in Python and silently degraded to shared patterns only in TypeScript.
- Austrian national numbers with a short area code were missed.
- Space-separated bank codes were missed.
- Country-prefixed postal codes were read as subtraction.
- Place names beginning `St.` suppressed the postal code before them. *(Python only)*
- Residence phrasing now counts as postal context. *(Python only)*
- `EMAIL` and `SOCIAL_HANDLE` missed non-ASCII local parts. *(TypeScript only)*

## [0.2.0]

### Added

- Initial TypeScript SDK, bringing the engine to npm. *(TypeScript only)*

## 0.1.0 - 2026-03-30

### Added

- First release. *(Python only)* 31 countries, 20+ PII entity types, checksum validation, two-pass detection, context-aware detection, batch processing, true async, referential integrity, Aho-Corasick acceleration, and zero required dependencies.

[Unreleased]: https://git.euredact.dev/euredact/rules-engine/compare/v1.2.0...main
[1.2.0]: https://git.euredact.dev/euredact/rules-engine/compare/v1.1.0...v1.2.0
[1.1.0]: https://git.euredact.dev/euredact/rules-engine/compare/v1.0.0...v1.1.0
[1.0.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.8.0...v1.0.0
[0.8.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.7.1...v0.8.0
[0.7.1]: https://git.euredact.dev/euredact/rules-engine/compare/v0.7.0...v0.7.1
[0.7.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.6.0...v0.7.0
[0.6.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.5.1...v0.6.0
[0.5.1]: https://git.euredact.dev/euredact/rules-engine/compare/v0.5.0...v0.5.1
[0.5.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.4.0...v0.5.0
[0.4.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.9...v0.4.0
[0.3.9]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.8...v0.3.9
[0.3.8]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.7...v0.3.8
[0.3.7]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.6...v0.3.7
[0.3.6]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.5...v0.3.6
[0.3.5]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.4...v0.3.5
[0.3.4]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.3...v0.3.4
[0.3.3]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.2...v0.3.3
[0.3.2]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.1...v0.3.2
[0.3.1]: https://git.euredact.dev/euredact/rules-engine/compare/v0.3.0...v0.3.1
[0.3.0]: https://git.euredact.dev/euredact/rules-engine/compare/v0.2.0...v0.3.0
[0.2.0]: https://git.euredact.dev/euredact/rules-engine/src/tag/v0.2.0
