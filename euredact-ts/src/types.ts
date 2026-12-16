export enum EntityType {
  /**
   * Canonical name for a person's name. `NAME` is kept below as a legacy alias
   * with the same value, exactly as `IBAN` aliases `BANK_ACCOUNT`, so
   * `EntityType.NAME === EntityType.PERSON_NAME` and existing code keeps
   * working — but the emitted value, and therefore the `[PERSON_NAME]`
   * placeholder written into redacted text, is canonical.
   *
   * Renamed rather than translated at the cloud boundary: two names for one
   * type is how a whole category goes missing when someone filters on the
   * spelling they happened to know. Nothing could have depended on the old
   * value — the type is cloud-only and the cloud tier was stubbed, so it was
   * never emitted.
   */
  PERSON_NAME = "PERSON_NAME",
  /** @deprecated legacy alias of {@link EntityType.PERSON_NAME} */
  // eslint-disable-next-line @typescript-eslint/no-duplicate-enum-values -- n8n's linter (rules-engine#286): a deliberate alias of the canonical type (public API)
  NAME = "PERSON_NAME",
  ADDRESS = "ADDRESS",
  /**
   * Canonical name for a bank account identifier. `IBAN` is kept below as a
   * legacy alias with the same value, so `EntityType.IBAN === EntityType.BANK_ACCOUNT`
   * and existing code keeps working — but the emitted value, and therefore the
   * `[BANK_ACCOUNT]` placeholder written into redacted text, is canonical.
   */
  BANK_ACCOUNT = "BANK_ACCOUNT",
  /** @deprecated legacy alias of {@link EntityType.BANK_ACCOUNT} */
  // eslint-disable-next-line @typescript-eslint/no-duplicate-enum-values -- n8n's linter (rules-engine#286): a deliberate alias of the canonical type (public API)
  IBAN = "BANK_ACCOUNT",
  BIC = "BIC",
  CREDIT_CARD = "CREDIT_CARD",
  PHONE = "PHONE",
  EMAIL = "EMAIL",
  DOB = "DOB",
  DATE_OF_DEATH = "DATE_OF_DEATH",
  NATIONAL_ID = "NATIONAL_ID",
  SSN = "SSN",
  TAX_ID = "TAX_ID",
  PASSPORT = "PASSPORT",
  DRIVERS_LICENSE = "DRIVERS_LICENSE",
  RESIDENCE_PERMIT = "RESIDENCE_PERMIT",
  LICENSE_PLATE = "LICENSE_PLATE",
  VIN = "VIN",
  VAT = "VAT",
  POSTAL_CODE = "POSTAL_CODE",
  IP_ADDRESS = "IP_ADDRESS",
  IPV6_ADDRESS = "IPV6_ADDRESS",
  MAC_ADDRESS = "MAC_ADDRESS",
  HEALTH_INSURANCE = "HEALTH_INSURANCE",
  HEALTHCARE_PROVIDER = "HEALTHCARE_PROVIDER",
  CHAMBER_OF_COMMERCE = "CHAMBER_OF_COMMERCE",
  /**
   * Employee, badge or customer number tied to a person.
   *
   * Emitted **only** when an explicit label names it — see `rules/cues.ts`.
   * There is no pattern for an internal identifier because there is no shape
   * for one; without the label, a digit run is not distinguishable from any
   * other. The type exists so that a labelled employee number is filed
   * correctly instead of being claimed by the phone pattern.
   */
  INTERNAL_ID = "INTERNAL_ID",
  IMEI = "IMEI",
  GPS_COORDINATES = "GPS_COORDINATES",
  UUID = "UUID",
  SOCIAL_HANDLE = "SOCIAL_HANDLE",
  SECRET = "SECRET",

  // ── [CLOUD EXTENSION] ────────────────────────────────────────────────────
  // Types only the cloud tier can detect. The rule engine never emits these —
  // there is no shape to match on — which is exactly why they exist: the
  // model's job is what the rules cannot catch. Named to match the detection
  // canon the service is trained and evaluated against.
  ORGANISATION_NAME = "ORGANISATION_NAME",
  JOB_TITLE = "JOB_TITLE",
  /** A city, town, village, commune or district the document links to a person; model gen 13 on (rules-engine#134). */
  LOCATION = "LOCATION",
  MEDICAL_CONDITION = "MEDICAL_CONDITION",
  SENSITIVE_ATTRIBUTE = "SENSITIVE_ATTRIBUTE",
  BIOMETRIC_REF = "BIOMETRIC_REF",
  FINANCIAL_AMOUNT = "FINANCIAL_AMOUNT",
  QUASI_IDENTIFIER = "QUASI_IDENTIFIER",
  /** Legacy alias of SECRET: every credential, the model's included, is SECRET (rules-engine#111). */
  // eslint-disable-next-line @typescript-eslint/no-duplicate-enum-values -- n8n's linter (rules-engine#286): a deliberate alias of the canonical type (public API)
  CREDENTIAL = "SECRET",
  URL = "URL",

  OTHER = "OTHER",
}

/**
 * Legacy type names accepted on input and mapped to their canonical form.
 * Kept in sync with the pipeline canon (config/entity_types.json →
 * legacy_aliases). The engine never *emits* these names.
 */
export const LEGACY_TYPE_ALIASES: Record<string, string> = {
  IBAN: "BANK_ACCOUNT",
  NAME: "PERSON_NAME",
  STREET_ADDRESS: "ADDRESS",
  NATIONALITY_ETHNICITY: "SENSITIVE_ATTRIBUTE",
  // The model labels prose credentials CREDENTIAL; the SDK reports every credential as SECRET (rules-engine#111).
  CREDENTIAL: "SECRET",
};

/**
 * Resolve a possibly-legacy type name to its canonical form.
 *
 * Mirrors `EntityType._missing_` in the Python SDK. An unrecognised name is
 * returned unchanged rather than dropped: a client one release behind the
 * service must not silently lose a whole category of PII.
 */
export function canonicalType(name: string): string {
  const upper = String(name ?? "").trim().toUpperCase();
  return LEGACY_TYPE_ALIASES[upper] ?? upper;
}

export enum DetectionSource {
  RULES = "rules",
  CLOUD = "cloud",
}

/**
 * One reason to believe a document belongs to a country.
 *
 * Emitted by entities that carry their country in the string — an IBAN's
 * country code, a `+CC` dialling prefix, a VAT prefix, an email ccTLD.
 * Auditable by design: every inference traces back to the span and the source
 * that produced it.
 */
export interface CountryEvidence {
  /** ISO 3166-1 alpha-2. */
  country: string;
  /** Which signal produced this — "ibanPrefix", "e164Prefix", ... */
  source: string;
  /** Natural-log odds. Derived from the corpus, not hand-tuned. */
  logOdds: number;
  /** Offsets into the text that was scanned. */
  span: [number, number];
}

export interface Detection {
  entityType: EntityType | string;
  start: number;
  end: number;
  text: string;
  source: DetectionSource;
  country: string | null;
  /**
   * How the type was arrived at: "high", "medium" or "low" for a rules
   * detection. For a span the cloud model found, the service's label for its
   * calibrated {@link Detection.score}: "high" (0.95 and above), "medium" (0.80
   * and above) or "low"; `null` when the service sends none (a model without
   * calibration, an older service). Never invented: "high" would claim the
   * checksum-backed evidence a rules detection has (rules-engine#108, #178).
   */
  confidence: string | null;
  /**
   * For a rules detection, the rule that found it: the pattern's description
   * ("Danish license plate — AA XX XXX, spaced"), "Custom pattern NAME", or a
   * structural detector ("Card number behind its label"). Suffixed
   * " — retyped by its label" when a label overruled the pattern's type, and
   * " — check digit failed, kept for its label" when a label kept a value whose
   * checksum failed. The same text in both SDKs. Absent for a cloud detection
   * (rules-engine#222).
   */
  rule?: string | null;
  /**
   * For a cloud `PERSON_NAME` span: which person it is, the same number on
   * every span of one person in this result (1, 2, ... in order of each
   * person's first span), so "Jānis Bērziņš" and "Jāņa" share it. Absent on
   * every other span, and on every span from a service that does not send it.
   * Reported only with `tokenize: true` and `groupNames` on, which label one
   * person with one token id; a document sent in parts is numbered over the
   * whole document (rules-engine#233).
   */
  entity?: number;
  /**
   * How strongly the document supports {@link Detection.country}, in [0, 1].
   *
   * 0 when no country was attributed or nothing corroborated it — which is the
   * signal that an attribution rests on a checksum alone.
   */
  countryConfidence?: number;
  /**
   * True when attributed to a country the caller did not declare.
   *
   * `countries` narrows *scoring*, never detection. An entity from outside the
   * declared set is emitted and flagged, not dropped: callers assert context,
   * they do not suppress evidence.
   */
  outOfScope?: boolean;
  /**
   * For a span the cloud model found: the service's calibrated estimate, in
   * [0, 1], that the redaction is warranted. Absent for a rules detection;
   * `null` for a cloud span the service did not score (rules-engine#178).
   *
   * A review aid only. It covers what the model found, never what it missed,
   * so it must not be used to drop a redaction.
   */
  score?: number | null;
}

/**
 * A detection the allowlist or `excludeTypes` kept out of the redacted output.
 *
 * An exemption is a deliberate decision to leave a direct identifier in a
 * document that otherwise claims to be redacted, so it is reported rather than
 * silently dropped: without this, "never detected" and "detected and kept"
 * look identical on the result.
 */
export interface Exemption {
  entityType: EntityType | string;
  start: number;
  end: number;
  text: string;
  /** The allowlist entry or allow pattern that matched, as the caller wrote
   *  it; for an excluded type, the type's canonical name. */
  rule: string;
  /** `"value"` for the literal allowlist, `"domain"` for allowlistDomains,
   *  `"pattern"` for allowPatterns (rules-engine#221), `"type"` for
   *  excludeTypes (rules-engine#125). */
  ruleKind: "value" | "domain" | "pattern" | "type";
}

/**
 * One reason a cloud request cost what it did. `code` is one of the service's
 * factor codes (`rules_only`, `document_length`, `instructions`,
 * `dense_document`, `special_category_check`, `long_document`, `batch_rate`),
 * kept as a string so a code added later on the service still arrives.
 */
export interface UsageFactor {
  code: string;
  /** One sentence explaining the factor, written by the service. */
  detail: string;
  /** `special_category_check` only: the kinds of data that triggered it. */
  types?: string[];
}

/**
 * What a cloud request cost, and why (rules-engine#89). A total and its
 * reasons, never a cost per step; `credits` is `round(tokens * billingRate)`,
 * the formula the service debits by.
 */
export interface Usage {
  tokens: number;
  billingRate: number;
  credits: number;
  factors: UsageFactor[];
}

/**
 * Something the model found that could not be placed in the document: the
 * service could not match it to a position in what it was sent, so nothing was
 * masked for it. Reported so a caller can decide, rather than never being told.
 */
export interface Unlocated {
  text: string;
  entityType: EntityType | string;
}

/**
 * The service's review recommendation for a cloud document (rules-engine#178).
 * {@link RedactResult.review} is `null` or absent when the service sends none:
 * a rules-only result, a model without calibration, an older service.
 */
export interface Review {
  /** The calibrated probability that the document still contains a value the
   *  model did not redact, in [0, 1]. */
  score: number | null;
  /** Whether the Workspace's review setting marks this document. False unless
   *  the Workspace turned review on (it is off by default). */
  recommended: boolean;
  /** Which rule decided `recommended`: "off", "threshold", "budget" or "warming_up". */
  basis: string | null;
  /** The kinds of data redacted in the document: "health", "special_category",
   *  "biometric", "identifiers", "financial". The service's flags and those of
   *  every type in the result, the ones the local rules masked before the call
   *  included (rules-engine#297). A missing flag means nothing of that kind was
   *  redacted, not that none is there. */
  flags: string[];
  /** The cloud spans the service labelled "low", in this result's offsets. */
  uncertain: Detection[];
}

/** One part of a document that was split ({@link CloudInfo.chunks}, rules-engine#183). */
export interface ChunkInfo {
  /** 0-based. */
  index: number;
  total: number;
  /** Where the part starts in the original text. */
  start: number;
  /** Where it ends (exclusive), in the original text. Parts overlap. */
  end: number;
  jobId: string | null;
  /** What the part cost, from the service's usage; `null` if it sent none. */
  tokens: number | null;
}

/** What the cloud service said about a request, beside its spans (rules-engine#89). */
export interface CloudInfo {
  /** The service's job id: for support, for `Jobs.retrieve`, and to recognise an
   *  idempotent replay. `null` for a batch document. */
  jobId: string | null;
  /** The public name of the model that answered, `null` when only rules ran. */
  modelVersion: string | null;
  /** What the request cost and why. Absent when the service does not report it
   *  (older versions, batch documents) or reported it malformed. */
  usage?: Usage;
  /** What the model found but could not place in the text it was sent. */
  unlocated: Unlocated[];
  /** The parts a document over the input cap was sent in, in order; absent when
   *  it went whole. `jobId` is then `null`: each part has its own
   *  (rules-engine#183). */
  chunks?: ChunkInfo[];
}

export interface RedactResult {
  redactedText: string;
  detections: Detection[];
  source: string;
  /** Reserved: always false in 1.x. Kept so that a future fallback mode can say so without an API change. */
  degraded: boolean;
  /**
   * Countries this document appears to belong to, strongest first, as
   * `[country, confidence]` with confidence in [0, 1].
   *
   * Inferred from entities that carry their country in the string. Reported so
   * the inference can be audited; it influences which national scheme is
   * attributed to an ambiguous value, never which spans are found.
   */
  inferredCountries: Array<[string, number]>;
  /** Every signal behind {@link RedactResult.inferredCountries}, with the span
   *  that produced it. The audit trail for a country attribution. */
  evidence: CountryEvidence[];
  /**
   * `"declared"` when the caller passed `countries`, `"inferred"` when the
   * country was worked out from the content.
   *
   * Named `detectionMode` rather than `mode` because `redact({ mode })`
   * already means the tier selector, which {@link RedactResult.source} reports.
   */
  detectionMode: string;
  /**
   * Token -> original text, populated by `redact(text, { tokenize: true })`.
   *
   * Hand it to `restore()` with the text that came back from wherever the
   * redacted text went. Every token is unique to this call: the same value in
   * another document gets a different token. Treat the mapping as read-only —
   * a cached result shares it with every caller.
   */
  tokens: Record<string, string>;
  /** Detections the allowlist kept out of the output, with the rule that
   *  matched. Empty unless an allowlist was in force. */
  exempted: Exemption[];
  /** What the cloud service reported beside the spans: job id, model, cost and
   *  anything it could not place. Absent on a rules-only result. */
  cloud?: CloudInfo;
  /** The service's review recommendation for the document, with its score; see
   *  {@link Review}. Absent for a rules-only result, `null` when the service
   *  sends none. */
  review?: Review | null;
  /**
   * The people the tokens label and the name to restore each by: the person's
   * full name without titles, as the service decided it. With `tokenize` and
   * `groupNames` in cloud mode; absent otherwise, and without a person the
   * service named no one. `restore()` given the result writes these names into
   * sentences the reply changed (rules-engine#248). Personal data, as the
   * token mapping is.
   */
  people?: Person[];
}

/** One person of a tokenized cloud result and the name to restore them by
 *  (`RedactResult.people`, rules-engine#248). */
export interface Person {
  /** The person's number, as on `Detection.entity`. */
  entity: number;
  /** The person's full name without titles, as the service decided it. */
  name: string;
  /** The person's token without a form letter, `PERSON_NAME_K7Q2`; set by the
   *  SDK when it labels the person. */
  token?: string;
}

/** A custom pattern as registered, from `customPatterns()` (rules-engine#223). */
export interface CustomPattern {
  name: string;
  pattern: string;
  /** The built-in validator's name or the caller's function, or null. */
  validator: string | CustomValidator | null;
  /** The words one of which must be near a match, or null for an ungated pattern. */
  context: string[] | null;
}

/** A custom pattern's own validator: is this matched text one? (rules-engine#216) */
export type CustomValidator = (value: string) => boolean;

export interface PatternDef {
  entityType: EntityType | string;
  pattern: string;
  /** A built-in validator's name ("luhn", "iban", ...), or for a custom
   *  pattern the caller's own function of the matched text. */
  validator: string | CustomValidator | null;
  description: string;
  contextKeywords: string[];
  requiresContext: boolean;
}

export interface CountryConfig {
  code: string;
  name: string;
  patterns: PatternDef[];
}
