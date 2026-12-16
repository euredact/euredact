"""Shared types for EuRedact PII detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class EntityType(str, Enum):
    """PII entity categories. Shared between rule engine and cloud tier.

    Names are canonical. ``EntityType.IBAN`` is kept as a **legacy alias** of
    :attr:`BANK_ACCOUNT` so existing code continues to work, but the emitted
    value — and therefore the ``[BANK_ACCOUNT]`` placeholder written into
    redacted text — is the canonical name.
    """

    PERSON_NAME = "PERSON_NAME"  # [CLOUD EXTENSION]
    NAME = "PERSON_NAME"  # legacy alias -> PERSON_NAME
    ADDRESS = "ADDRESS"  # [CLOUD EXTENSION]
    BANK_ACCOUNT = "BANK_ACCOUNT"
    IBAN = "BANK_ACCOUNT"  # legacy alias -> BANK_ACCOUNT
    BIC = "BIC"
    CREDIT_CARD = "CREDIT_CARD"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    DOB = "DOB"
    DATE_OF_DEATH = "DATE_OF_DEATH"
    NATIONAL_ID = "NATIONAL_ID"
    SSN = "SSN"
    TAX_ID = "TAX_ID"
    PASSPORT = "PASSPORT"
    DRIVERS_LICENSE = "DRIVERS_LICENSE"
    RESIDENCE_PERMIT = "RESIDENCE_PERMIT"
    LICENSE_PLATE = "LICENSE_PLATE"
    VIN = "VIN"
    VAT = "VAT"
    POSTAL_CODE = "POSTAL_CODE"
    IP_ADDRESS = "IP_ADDRESS"
    IPV6_ADDRESS = "IPV6_ADDRESS"
    MAC_ADDRESS = "MAC_ADDRESS"
    HEALTH_INSURANCE = "HEALTH_INSURANCE"
    HEALTHCARE_PROVIDER = "HEALTHCARE_PROVIDER"
    CHAMBER_OF_COMMERCE = "CHAMBER_OF_COMMERCE"
    INTERNAL_ID = "INTERNAL_ID"
    """Employee, badge or customer number tied to a person.

    Emitted **only** when an explicit label names it — see
    :mod:`euredact.rules.cues`. There is no pattern for an internal identifier
    because there is no shape for one; without the label, a digit run is not
    distinguishable from any other. The type exists so that a labelled employee
    number is filed correctly instead of being claimed by the phone pattern.
    """
    IMEI = "IMEI"
    GPS_COORDINATES = "GPS_COORDINATES"
    UUID = "UUID"
    SOCIAL_HANDLE = "SOCIAL_HANDLE"
    SECRET = "SECRET"

    # [CLOUD EXTENSION] Types only the cloud tier can detect. The rule engine
    # never emits these -- there is no shape to match on -- which is exactly why
    # they exist: the model's job is what the rules cannot catch. Present in the
    # enum so a cloud detection is a first-class Detection rather than a bare
    # string, and named to match the detection canon the service returns.
    ORGANISATION_NAME = "ORGANISATION_NAME"
    JOB_TITLE = "JOB_TITLE"
    # A city, town, village, commune or district the document links to a
    # person (canon 2026-10-28). Returned by the model from gen 13 on; in the
    # enum so it can be named in exclude_types (rules-engine#134).
    LOCATION = "LOCATION"
    MEDICAL_CONDITION = "MEDICAL_CONDITION"
    SENSITIVE_ATTRIBUTE = "SENSITIVE_ATTRIBUTE"
    BIOMETRIC_REF = "BIOMETRIC_REF"
    FINANCIAL_AMOUNT = "FINANCIAL_AMOUNT"
    QUASI_IDENTIFIER = "QUASI_IDENTIFIER"
    # One type for every credential (decided on rules-engine#111): the model's
    # CREDENTIAL (prose passwords, connection-string secrets) and the rules'
    # SECRET (shaped keys and tokens) are both reported as SECRET. Kept as an
    # alias, like IBAN, so code naming EntityType.CREDENTIAL keeps working.
    CREDENTIAL = "SECRET"  # legacy alias -> SECRET
    URL = "URL"

    OTHER = "OTHER"

    @classmethod
    def _missing_(cls, value: object) -> "EntityType | None":
        """Resolve legacy type names so ``EntityType("IBAN")`` keeps working."""
        if isinstance(value, str):
            canonical = LEGACY_TYPE_ALIASES.get(value.upper())
            if canonical is not None:
                return cls(canonical)
        return None


# Legacy type names accepted on input and mapped to their canonical form.
# Kept in sync with the pipeline canon (config/entity_types.json →
# legacy_aliases). The engine never *emits* these names.
LEGACY_TYPE_ALIASES: dict[str, str] = {
    "IBAN": "BANK_ACCOUNT",
    # The cloud extension shipped as NAME while the detection canon the service
    # is trained and evaluated against calls it PERSON_NAME. Renamed rather than
    # translated at the boundary: two names for one type is how a whole category
    # goes missing when someone filters on the spelling they happened to know.
    # Nothing could depend on the old value -- the cloud tier was stubbed, so
    # NAME was never emitted by anything.
    "NAME": "PERSON_NAME",
    "STREET_ADDRESS": "ADDRESS",
    "NATIONALITY_ETHNICITY": "SENSITIVE_ATTRIBUTE",
    # The service's model labels prose credentials CREDENTIAL; the SDK reports
    # every credential as SECRET (rules-engine#111).
    "CREDENTIAL": "SECRET",
}


def canonical_type(name: str) -> str:
    """Resolve a possibly-legacy type name to its canonical form.

    ``canonical_type("IBAN") == "BANK_ACCOUNT"``. An unrecognised name is
    returned upper-cased rather than dropped. Mirrors the TypeScript SDK's
    ``canonicalType``, which both SDKs now export (rules-engine#159).
    """
    upper = str(name or "").strip().upper()
    return LEGACY_TYPE_ALIASES.get(upper, upper)


class DetectionSource(str, Enum):
    """Where a detection originated."""

    RULES = "rules"
    CLOUD = "cloud"  # [CLOUD EXTENSION]


@dataclass(frozen=True)
class CountryEvidence:
    """One reason to believe a document belongs to a country.

    Emitted by entities that carry their country in the string — an IBAN's
    country code, a `+CC` dialling prefix, a VAT prefix, an email ccTLD.
    Auditable by design: every inference traces back to the span and the source
    that produced it.
    """

    country: str
    """ISO 3166-1 alpha-2."""
    source: str
    """Which signal produced this — "iban_prefix", "e164_prefix", ..."""
    log_odds: float
    """Natural-log odds. Derived from the corpus, not hand-tuned; see
    euredact.rules.evidence.WEIGHTS."""
    span: tuple[int, int]
    """Offsets into the text that was scanned."""


@dataclass(frozen=True)
class Detection:
    """A single PII detection in the input text."""

    entity_type: EntityType | str
    start: int
    end: int
    text: str
    source: DetectionSource
    country: str | None
    confidence: str | None = "high"
    """How the type was arrived at: "high", "medium" or "low" for a rules
    detection. For a span the cloud model found, the service's label for its
    calibrated :attr:`score`: "high" (0.95 and above), "medium" (0.80 and
    above) or "low"; ``None`` when the service sends none (a model without
    calibration, an older service). Never invented: "high" would claim the
    checksum-backed evidence a rules detection has (rules-engine#108, #178)."""
    country_confidence: float = 0.0
    """How strongly the document supports :attr:`country`, in [0, 1].

    0.0 when no country was attributed or nothing corroborated it — which is
    the signal that an attribution rests on a checksum alone.
    """
    out_of_scope: bool = False
    """True when attributed to a country the caller did not declare.

    ``countries=`` narrows *scoring*, never detection. An entity from outside
    the declared set is emitted and flagged, not dropped: callers assert
    context, they do not suppress evidence.
    """
    score: float | None = None
    """For a span the cloud model found: the service's calibrated estimate, in
    [0, 1], that the redaction is warranted. ``None`` for a rules detection,
    and for a cloud span the service did not score (rules-engine#178).

    A review aid only. It covers what the model found, never what it missed,
    so it must not be used to drop a redaction.
    """
    rule: str | None = None
    """For a rules detection, the rule that found it: the pattern's description
    ("Danish license plate — AA XX XXX, spaced"), ``"Custom pattern NAME"``,
    or a structural detector ("Card number behind its label"). It is suffixed
    " — retyped by its label" when a label overruled the pattern's type, and
    " — check digit failed, kept for its label" when a label kept a value whose
    checksum failed. The same text in both SDKs. ``None`` for a cloud
    detection (rules-engine#222)."""
    entity: int | None = None
    """For a cloud ``PERSON_NAME`` span: which person it is, the same number on
    every span of one person in this result (1, 2, ... in order of each
    person's first span), so "Jānis Bērziņš" and "Jāņa" share it. ``None`` for
    every other span, and for every span from a service that does not send it.
    Reported only with ``tokenize=True`` and ``group_names=True``, which label
    one person with one token id; a document sent in parts is numbered over the
    whole document (rules-engine#233)."""


@dataclass(frozen=True)
class Exemption:
    """A detection the allowlist or ``exclude_types`` kept out of the output.

    An exemption is a deliberate decision to leave a direct identifier in a
    document that otherwise claims to be redacted, so it is reported rather
    than silently dropped: without this, "never detected" and "detected and
    kept" look identical on the result.
    """

    entity_type: EntityType | str
    start: int
    end: int
    text: str
    #: The allowlist entry or allow pattern that matched, as the caller wrote
    #: it; for an excluded type, the type's canonical name.
    rule: str
    #: ``"value"`` for the literal allowlist, ``"domain"`` for allowlist_domains,
    #: ``"pattern"`` for allow_patterns (rules-engine#221), ``"type"`` for
    #: exclude_types (rules-engine#125).
    rule_kind: str = "value"


@dataclass(frozen=True)
class CustomPattern:
    """A custom pattern as registered, from ``custom_patterns()`` (rules-engine#223)."""

    name: str
    pattern: str
    #: The built-in validator's name or the caller's function, or None.
    validator: str | Callable[[str], bool] | None = None
    #: The words one of which must be near a match, or None for an ungated pattern.
    context: tuple[str, ...] | None = None


@dataclass(frozen=True)
class UsageFactor:
    """One reason a cloud request cost what it did.

    ``code`` is one of the service's factor codes -- ``rules_only``,
    ``document_length``, ``instructions``, ``dense_document``,
    ``special_category_check``, ``long_document``, ``batch_rate`` -- kept as a
    string so a code added later on the service still arrives.
    """

    code: str
    #: One sentence explaining the factor, written by the service.
    detail: str = ""
    #: ``special_category_check`` only: the kinds of data that triggered it.
    types: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Usage:
    """What a cloud request cost, and why (rules-engine#89).

    A total and its reasons, never a cost per step. ``credits`` is
    ``round(tokens * billing_rate)``, the formula the service debits by.
    """

    tokens: int
    billing_rate: float
    credits: int
    factors: tuple[UsageFactor, ...] = ()


@dataclass(frozen=True)
class Unlocated:
    """Something the model found that could not be placed in the document.

    The service could not match the text it reported to a position in what it
    was sent, so nothing was masked for it. Reported so a caller can decide
    what to do, rather than never being told.
    """

    text: str
    entity_type: EntityType | str


@dataclass(frozen=True)
class Review:
    """The service's review recommendation for a cloud document
    (rules-engine#178). ``RedactResult.review`` is ``None`` when the service
    sends none: a rules-only result, a model without calibration, an older
    service."""

    score: float | None = None
    """The calibrated probability that the document still contains a value the
    model did not redact, in [0, 1]."""

    recommended: bool = False
    """Whether the Workspace's review setting marks this document. False unless
    the Workspace turned review on (it is off by default)."""

    basis: str | None = None
    """Which rule decided :attr:`recommended`: "off", "threshold", "budget" or
    "warming_up"."""

    flags: tuple[str, ...] = ()
    """The kinds of data redacted in the document: "health",
    "special_category", "biometric", "identifiers", "financial". The service's
    flags and those of every type in the result, the ones the local rules
    masked before the call included (rules-engine#297). A missing flag means
    nothing of that kind was redacted, not that none is there."""

    uncertain: tuple[Detection, ...] = ()
    """The cloud spans the service labelled "low", in this result's offsets."""


@dataclass(frozen=True)
class ChunkInfo:
    """One part of a document that was split (``CloudInfo.chunks``)."""

    index: int
    """0-based."""
    total: int
    start: int
    """Where the part starts in the original text."""
    end: int
    """Where it ends (exclusive), in the original text. Parts overlap."""
    job_id: str | None = None
    tokens: int | None = None
    """What the part cost, from the service's usage; ``None`` if it sent none."""


@dataclass(frozen=True)
class Person:
    """One person of a tokenized cloud result and the name to restore them by
    (``RedactResult.people``, rules-engine#248)."""

    entity: int
    """The person's number, as on :attr:`Detection.entity`."""
    name: str
    """The person's full name without titles, as the service decided it."""
    token: str | None = None
    """The person's token without a form letter, ``PERSON_NAME_K7Q2``; set
    by the SDK when it labels the person."""


@dataclass(frozen=True)
class CloudInfo:
    """What the cloud service said about a request, beside its spans
    (rules-engine#89)."""

    job_id: str | None = None
    """The service's job id: for support, for :meth:`euredact.cloud.Jobs.retrieve`,
    and to recognise an idempotent replay (the same key returns the same id).
    ``None`` for a batch document."""

    model_version: str | None = None
    """The public name of the model that answered, ``None`` when only rules ran."""

    usage: Usage | None = None
    """What the request cost and why. ``None`` when the service does not report
    it (older versions, batch documents) or reported it malformed: a cost
    report never fails a redaction."""

    unlocated: tuple[Unlocated, ...] = ()
    """What the model found but could not place in the text it was sent."""

    chunks: tuple[ChunkInfo, ...] = ()
    """The parts a document over the service's input cap was split into and
    sent as, in order (rules-engine#183). Empty when it was sent whole; then
    :attr:`job_id` is its job. A split document has no single job, so
    :attr:`job_id` is ``None`` and :attr:`usage` is the sum over the parts."""


@dataclass
class RedactResult:
    """Returned by redact()."""

    redacted_text: str
    detections: list[Detection]
    source: str = "rules"
    #: Reserved: always False in 1.x. Kept so that a future fallback mode can
    #: say so without an API change.
    degraded: bool = False

    inferred_countries: tuple[tuple[str, float], ...] = ()
    """Countries this document appears to belong to, strongest first, as
    ``(country, confidence)`` with confidence in [0, 1].

    Inferred from entities that carry their country in the string. Reported so
    the inference can be audited; it influences which national scheme is
    attributed to an ambiguous value, never which spans are found.
    """

    evidence: tuple[CountryEvidence, ...] = ()
    """Every signal behind :attr:`inferred_countries`, with the span that
    produced it. The audit trail for a country attribution."""

    detection_mode: str = "declared"
    """``"declared"`` when the caller passed ``countries=``, ``"inferred"``
    when the country was worked out from the content.

    Named ``detection_mode`` rather than ``mode`` because ``redact(mode=...)``
    already means the tier selector (``"rules"`` / ``"cloud"``), which
    :attr:`source` reports.
    """

    exempted: list[Exemption] = field(default_factory=list)
    """Detections the allowlist kept out of the output, with the rule that
    matched. Empty unless an allowlist was in force. See
    :class:`Exemption`."""

    cloud: CloudInfo | None = None
    """What the cloud service reported beside the spans: job id, model, cost
    and anything it could not place. ``None`` for a rules-only result."""

    tokens: dict[str, str] = field(default_factory=dict)
    """Token -> original text, populated by ``redact(tokenize=True)``.

    Hand it to :func:`euredact.restore` with the text that came back from
    wherever the redacted text went. Every token is unique to this call:
    the same value in another document gets a different token. Treat the
    mapping as read-only -- a cached result shares it with every caller.
    """

    review: Review | None = None
    """The service's review recommendation for the document, with its score;
    see :class:`Review`. ``None`` for a rules-only result and when the service
    sends none.

    Last, after ``tokens``: a field added in a minor release goes at the end,
    so a ``RedactResult`` built positionally against 1.0.0 still binds its
    arguments to the same fields."""

    people: list[Person] = field(default_factory=list)
    """The people the tokens label and the name to restore each by: the
    person's full name without titles, as the service decided it. With
    ``tokenize=True`` and ``group_names=True`` in cloud mode; empty otherwise,
    and for a person the service named no one. :func:`euredact.restore`
    given the result writes these names into sentences the reply changed
    (rules-engine#248). Personal data, as the token mapping is.

    After ``review``, for the reason given there."""
