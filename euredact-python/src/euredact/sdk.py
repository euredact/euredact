"""Orchestrator: runs the detection pipeline and applies replacements."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import inspect
import json
import re
import secrets
import threading
import unicodedata
import warnings
from bisect import bisect_left, bisect_right
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from typing import Callable, Iterable, Iterator, Mapping, Sequence

from euredact.cache import ResultCache
from euredact.normalizer import map_offset_to_original, normalize
from euredact.rules.bic_registry import registry_generation
from euredact.rules.context import DocumentContext
from euredact.rules.engine import (
    RuleEngine,
    _validate_custom_pattern,
    check_country_arg,
)
from euredact.rules.evidence import weights_to_ranking
from euredact.types import (
    CustomPattern,
    Detection,
    DetectionSource,
    EntityType,
    Exemption,
    Person,
    RedactResult,
    Review,
)

# Date entity types — opt-in via detect_dates=True
_DATE_TYPES = frozenset({EntityType.DOB, EntityType.DATE_OF_DEATH})

# Default thread pool for async offloading
_DEFAULT_POOL = ThreadPoolExecutor()


# Special-category types (GDPR Art. 9). When one of these and another type
# cover the same text, the placeholder names the other one, so the mask does
# not disclose the category (canon cross-cutting rule 17, rules-engine#139).
_SENSITIVE_TYPES = frozenset({"MEDICAL_CONDITION", "SENSITIVE_ATTRIBUTE", "BIOMETRIC_REF"})


_MASK_STYLES = ("label", "mask", "partial")
#: How many letters and digits "partial" shows of an identifier, and how many
#: it must have for any to be shown.
_PARTIAL_VISIBLE = 4
_PARTIAL_MINIMUM = 8
#: Identifiers: the types "mask" and "partial" mask in their own format, and
#: whose last four "partial" shows, as a card's or an account's ending is
#: printed so people can recognise it. Every other value is masked as a fixed
#: shape that tells nothing of its length (rules-engine#293).
_IDENTIFIER_TYPES = frozenset({
    "CREDIT_CARD", "BANK_ACCOUNT", "IBAN", "PHONE", "NATIONAL_ID", "SSN", "TAX_ID",
    "VAT", "PASSPORT", "DRIVERS_LICENSE", "RESIDENCE_PERMIT", "HEALTH_INSURANCE",
    "HEALTHCARE_PROVIDER", "CHAMBER_OF_COMMERCE", "INTERNAL_ID", "IMEI", "VIN",
})


def _masked_whole(kind: object, char: str) -> str:
    """A value that is no identifier, masked as a fixed shape: ``*****``, or
    ``*****@***.**`` for an e-mail address, whatever its length."""
    if kind == "EMAIL":
        return f"{char * 5}@{char * 3}.{char * 2}"
    return char * 5


def _check_masking(mask_style: object, mask_char: object, replacement: object) -> None:
    """Refuse a masking option the caller cannot have meant (rules-engine#218)."""
    if mask_style is not None and mask_style not in _MASK_STYLES:
        raise ValueError(f"unknown mask_style {mask_style!r}; expected one of "
                         + ", ".join(repr(s) for s in _MASK_STYLES))
    if mask_char is not None and (not isinstance(mask_char, str) or len(mask_char) != 1):
        raise ValueError("mask_char must be a single character")
    if replacement is not None and not callable(replacement):
        raise TypeError("replacement must be a function of the Detection")
    if mask_char is not None and mask_style in (None, "label") and replacement is None:
        raise ValueError("mask_char applies to mask_style 'mask' or 'partial'")


def _masked(value: str, char: str, visible: int) -> str:
    """*value* with every letter and digit but the last *visible* replaced."""
    remaining = sum(c.isalnum() for c in value)
    out = []
    for c in value:
        if c.isalnum():
            out.append(c if remaining <= visible else char)
            remaining -= 1
        else:
            out.append(c)
    return "".join(out)


class _Masking:
    """A label function for a mask style or a caller's replacement, plus the
    cache key it contributes (None: do not cache)."""

    def __init__(self, label_for: Callable[[Detection, str], str], key: str | None) -> None:
        self.label_for = label_for
        self.key = key

    def __call__(self, det: Detection, value: str) -> str:
        return self.label_for(det, value)


def _masker(
    mask_style: str | None, mask_char: str | None,
    replacement: Callable[[Detection], str] | None,
) -> _Masking | None:
    """The label function a call's masking options ask for, or None for labels."""
    if replacement is not None:
        def call(det: Detection, _value: str) -> str:
            out = replacement(det)
            if not isinstance(out, str):
                raise TypeError(f"replacement returned {type(out).__name__}, not str")
            return out
        return _Masking(call, None)
    if mask_style in (None, "label"):
        return None
    char = mask_char or "*"
    visible = _PARTIAL_VISIBLE if mask_style == "partial" else 0

    def label(det: Detection, value: str) -> str:
        kind = getattr(det.entity_type, "value", det.entity_type)
        if kind not in _IDENTIFIER_TYPES:
            return _masked_whole(kind, char)
        shown = sum(c.isalnum() for c in value) >= _PARTIAL_MINIMUM
        return _masked(value, char, visible if shown else 0)
    return _Masking(label, f"{mask_style}:{char}")


def _region_label_source(region: list[Detection], start: int, end: int) -> Detection:
    """The detection whose type labels the region ``[start, end)``.

    A span covering the whole region first, then a non-sensitive type, then
    the longest span, the earliest, and the type name, so the choice does not
    depend on the order the service listed the spans in.
    """
    def key(det: Detection) -> tuple:
        name = _type_label(det.entity_type)
        return (not (det.start <= start and det.end >= end), name in _SENSITIVE_TYPES,
                -(det.end - det.start), det.start, name)
    return min(region, key=key)


def _apply_replacements(
    text: str,
    detections: list[Detection],
    label_for: Callable[[Detection, str], str],
) -> str:
    """Splice a label over every detection and return the masked text.

    *detections* must be sorted by ``(start, -end)``. *label_for* receives the
    detection and the exact slice of *text* the label replaces, and returns the
    label.

    Labels are resolved right-to-left because the referential mapper numbers
    each entity type in call order, and that order is part of the output
    contract. The string itself is then assembled in a single forward pass:
    rebuilding it per detection copied the whole document each time, which is
    O(document x detections) -- 268 ms of pure copying on a 1 MB document with
    8,000 detections, versus 0.7 ms here.

    Spans from the rule engine are deduplicated and non-overlapping. Spans
    from elsewhere (the cloud service) may overlap, with different types over
    the same characters. Spans sharing a character form one region, masked
    whole under one label (rules-engine#139): masking each span on its own
    either leaked a tail or split one value over two labels. *label_for* then
    receives the detection whose type names the region (see
    ``_region_label_source``), carrying the region's extent and text.
    """
    regions: list[tuple[list[Detection], int, int]] = []
    for det in detections:
        if det.end <= det.start:
            continue
        if regions and det.start < regions[-1][2]:
            group, start, end = regions[-1]
            group.append(det)
            regions[-1] = (group, start, max(end, det.end))
        else:
            regions.append(([det], det.start, det.end))

    labels: list[str] = [""] * len(regions)
    for idx in range(len(regions) - 1, -1, -1):
        group, start, end = regions[idx]
        det = group[0] if len(group) == 1 else _region_label_source(group, start, end)
        if det.start != start or det.end != end:
            det = replace(det, start=start, end=end, text=text[start:end])
        labels[idx] = label_for(det, text[start:end])

    parts: list[str] = []
    pos = 0
    for (_group, start, end), label in zip(regions, labels):
        parts.append(text[pos:start])
        parts.append(label)
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


#: One label in the text sent to the cloud tier: where it sits in the masked
#: text, and the extent of the original it replaced.
_WireLabel = tuple[int, int, int, int]


def _takes_keyword(fn: Callable[..., object], name: str) -> bool:
    """Whether *fn* accepts the keyword *name*, by name or through ``**kwargs``."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.name == name or p.kind is p.VAR_KEYWORD for p in params)


def _mask_for_cloud(
    text: str, detections: list[Detection]
) -> tuple[str, list[_WireLabel]]:
    """Bracket-mask *text* and record where each label landed.

    Returns what is sent to the cloud tier, plus one ``(masked_start,
    masked_end, start, end)`` per label. Everything between labels is copied
    unchanged, so the labels are all it takes to carry an offset from the
    masked text back to the original.

    Always ``[TYPE]``, whatever label scheme the caller asked for. That is the
    syntax the model was trained on, where a placeholder means "already
    handled, do not list it". A token or a numbered label would be read as
    ordinary text, so the format on the wire is a model contract and not an
    output option.
    """
    parts: list[str] = []
    labels: list[_WireLabel] = []
    pos = out = 0
    for det in detections:
        start = max(det.start, pos)
        if det.end <= start:
            continue
        label = f"[{_type_label(det.entity_type)}]"
        out += start - pos
        parts.append(text[pos:start])
        parts.append(label)
        labels.append((out, out + len(label), start, det.end))
        out += len(label)
        pos = det.end
    parts.append(text[pos:])
    return "".join(parts), labels


def _onto_original(
    spans: list[Detection], masked: str, text: str, labels: list[_WireLabel]
) -> list[Detection]:
    """Carry the service's spans from the masked text onto the original.

    The service only ever saw *masked*, so its offsets index that. An offset
    in copied text shifts by whatever the labels before it added or removed.
    An offset inside a label has no counterpart in the original, so it snaps
    outward to the edge of the value the label replaced: an address the model
    reports around ``[POSTAL_CODE]`` covers the postal code, never half of it.
    Over-masking is the safe direction.

    A span lying wholly inside one label describes the label, not the
    document. It is dropped; the local detection behind the label stands.

    Raises :class:`CloudError` when a span does not match the text that was
    sent. Such a span cannot be placed, and masking where it points would
    cover the wrong characters and leave the right ones in the clear.
    """
    from euredact.cloud.client import CloudError

    label_starts = [label[0] for label in labels]
    placed: list[Detection] = []
    for span in spans:
        if (not 0 <= span.start <= span.end <= len(masked)
                or masked[span.start : span.end] != span.text):
            raise CloudError(
                "span offsets do not match the text that was sent; cannot "
                "place the service's detections in the document")
        if span.start == span.end:
            continue

        start = span.start
        at = bisect_right(label_starts, span.start) - 1
        if at >= 0:
            _, masked_end, orig_start, orig_end = labels[at]
            if span.end <= masked_end:
                continue
            start = (orig_start if span.start < masked_end
                     else orig_end + span.start - masked_end)

        end = span.end
        at = bisect_left(label_starts, span.end) - 1
        if at >= 0:
            _, masked_end, _, orig_end = labels[at]
            end = orig_end + max(0, span.end - masked_end)

        placed.append(replace(span, start=start, end=end, text=text[start:end]))
    return placed


def _span_onto_original(
    start: int, end: int, masked: str, text: str, labels: list[_WireLabel]
) -> tuple[int, int]:
    """A range of the masked text, as the range of the original it covers."""
    probe = Detection(entity_type="CHUNK", start=start, end=end, text=masked[start:end],
                      source=DetectionSource.CLOUD, country=None)
    placed = _onto_original([probe], masked, text, labels)
    return (placed[0].start, placed[0].end) if placed else (start, end)


#: The review block's content flags and the types behind each, as the gateway
#: has them (euredact-inference core/confidence.py, CONTENT_FLAGS), pinned by
#: ``conformance/review_flags.json``.
_CONTENT_FLAGS: dict[str, frozenset[str]] = {
    "health": frozenset({"MEDICAL_CONDITION", "HEALTH_INSURANCE"}),
    "special_category": frozenset({"SENSITIVE_ATTRIBUTE"}),
    "biometric": frozenset({"BIOMETRIC_REF"}),
    "identifiers": frozenset({"NATIONAL_ID", "PASSPORT", "TAX_ID", "SSN",
                              "DRIVERS_LICENSE", "RESIDENCE_PERMIT"}),
    "financial": frozenset({"BANK_ACCOUNT", "CREDIT_CARD"}),
}


def _review_flags(service: Sequence[str], types: Iterable[str]) -> tuple[str, ...]:
    """The kinds of data redacted in a result: the service's flags, and those
    of every type redacted, the ones the local rules masked before the call
    included. The service sees those only as placeholders, so it never flags
    them (rules-engine#297). The table's flags in its order, then any service
    flag it does not know, in the service's order."""
    present = set(types)
    known = [f for f, members in _CONTENT_FLAGS.items() if f in service or present & members]
    return (*known, *(f for f in dict.fromkeys(service) if f not in _CONTENT_FLAGS))


def _with_redacted_flags(review: Review | None, detections: Sequence[Detection]) -> Review | None:
    """*review* with :func:`_review_flags` over *detections*, the result's."""
    if review is None:
        return None
    return replace(review, flags=_review_flags(
        review.flags, (_type_label(d.entity_type) for d in detections)))


def _review_onto_original(
    review: Review | None, masked: str, text: str, labels: list[_WireLabel],
    keep: Callable[[list[Detection]], list[Detection]] | None = None,
) -> Review | None:
    """The service's review block with its uncertain spans in the original's
    offsets, placed as every other cloud span is (rules-engine#178). *keep*
    applies the caller's allowlists and excluded types to them, as to the
    detections: a reviewer is not asked to look at what the caller said to
    leave alone (rules-engine#203)."""
    if review is None or not review.uncertain:
        return review
    spans = _onto_original(list(review.uncertain), masked, text, labels)
    if keep is not None:
        spans = keep(spans)
    return replace(review, uncertain=tuple(spans))


class ReferentialMapper:
    """Maps real PII values to consistent labels within a session.

    Ensures referential integrity: the same input value always maps to
    the same label (e.g. ``EMAIL_1``), so relationships between
    occurrences are preserved in the redacted output.

    .. warning::
       The mapping is keyed on the **raw PII value** and is never evicted —
       evicting would hand a previously seen value a second label and quietly
       break the guarantee above. Two consequences worth designing around:

       * It grows for as long as the process runs. Call :meth:`clear` (or
         :meth:`EuRedact.clear`) between workloads; a warning is emitted once
         the mapping passes :data:`MAPPING_WARN_THRESHOLD` entries.
       * Labels are shared by every caller of the same instance — including
         every caller of the module-level :func:`euredact.redact`. A label
         repeated across two documents reveals that they contain the same
         underlying value, so give each tenant its own :class:`EuRedact`
         instance rather than sharing the module-level one.
    """

    #: Entry count at which a one-time warning is emitted.
    MAPPING_WARN_THRESHOLD = 100_000

    def __init__(self) -> None:
        self._counters: dict[EntityType, int] = {}
        self._mapping: dict[str, str] = {}
        self._warned = False
        # aredact and aredact_batch label from pool threads. Unlocked, two new
        # values could read the same counter and share a label, and a shared
        # label says two values are one (rules-engine#150).
        self._lock = threading.Lock()

    def get_label(self, text: str, entity_type: EntityType | str) -> str:
        """Return consistent label. Same input always returns same output."""
        warn_at = 0
        with self._lock:
            label = self._mapping.get(text)
            if label is None:
                self._counters[entity_type] = self._counters.get(entity_type, 0) + 1
                n = self._counters[entity_type]
                type_label = entity_type.value if isinstance(entity_type, EntityType) else entity_type
                label = self._mapping[text] = f"{type_label}_{n}"
                if not self._warned and len(self._mapping) > self.MAPPING_WARN_THRESHOLD:
                    self._warned = True
                    warn_at = len(self._mapping)
        if warn_at:
            warnings.warn(
                f"Referential integrity mapping holds "
                f"{warn_at} raw PII values and is never evicted. "
                f"Call clear() between workloads to release them.",
                ResourceWarning,
                stacklevel=2,
            )
        return label

    def clear(self) -> None:
        """Remove all stored PII mappings from memory."""
        with self._lock:
            self._counters.clear()
            self._mapping.clear()


#: Types whose separators are presentational: the same identifier stays the
#: same value however it is spaced, hyphenated or dotted. An allowlisted IBAN
#: must be exempted whether the document writes NL91ABNA0417164300 or
#: NL91 ABNA 0417 1643 00 (issue rules-engine#15).
#:
#: Free-text types are deliberately absent. Folding separators in an address
#: would make `jan.devries@acme.be` exempt `jandevries@acme.be`, a different
#: mailbox at most providers; folding an organisation name would make
#: `ACME NV` exempt `ACMENV`, which can be a different company.
_SEPARATOR_INSENSITIVE = frozenset({
    EntityType.BANK_ACCOUNT, EntityType.BIC, EntityType.CREDIT_CARD,
    EntityType.PHONE, EntityType.VAT, EntityType.NATIONAL_ID, EntityType.SSN,
    EntityType.TAX_ID, EntityType.PASSPORT, EntityType.DRIVERS_LICENSE,
    EntityType.RESIDENCE_PERMIT, EntityType.HEALTH_INSURANCE,
    EntityType.CHAMBER_OF_COMMERCE, EntityType.IMEI, EntityType.VIN,
})

#: Types that carry a domain an owner may want exempted wholesale.
_DOMAIN_BEARING = frozenset({EntityType.EMAIL, EntityType.URL})

_SEPARATORS = re.compile(r"[\s.\-/()]+")


def check_allowlist_arg(value: object, param: str = "allowlist") -> None:
    """Reject a bare string where a list of allowlisted values is expected.

    ``allowlist="ACME NV"`` is iterable, so it would become the one-character
    entries ``"A"``, ``"C"``, ... -- none of which is a whole detection, so
    nothing is exempted and the caller's own name is redacted after all. Same
    reasoning as :func:`check_country_arg`: a wrong type is a programming
    error with no correct interpretation to fall back on.
    """
    if isinstance(value, (str, bytes)):
        shown = value.decode(errors="replace") if isinstance(value, bytes) else value
        raise TypeError(
            f"{param} must be a list of values, not a bare string. "
            f"Pass {param}=[{shown!r}] rather than {param}={shown!r}.")


def _allowlist_key(value: str) -> str:
    """The form an allowlist entry and a detected value are compared in.

    NFC because the rule engine matches on NFC-normalised text while the
    document may be NFD; case-insensitive because an org name in a heading
    is the same org name.
    """
    return unicodedata.normalize("NFC", value).strip().lower()


def _folded_key(value: str) -> str:
    """:func:`_allowlist_key` with presentational separators removed.

    Prefixed so that it shares no key with an unfolded entry. In one keyspace
    an exact lookup found other entries' folded forms, and folding, meant for
    the identifier types only, applied to every type: ``allowlist=["Xk92!
    mQz7Lp4w"]`` exempted the SECRET ``Xk92!mQz7Lp4w`` (rules-engine#150).
    """
    return "\x00" + _SEPARATORS.sub("", _allowlist_key(value))


def _normalize_allowlist(values: list[str] | None) -> dict[str, str]:
    """Comparison key -> the entry as the caller wrote it (for reporting)."""
    check_allowlist_arg(values)
    out: dict[str, str] = {}
    for v in values or ():
        if v and v.strip():
            out.setdefault(_allowlist_key(v), v)
            out.setdefault(_folded_key(v), v)
    return out


def _normalize_domains(values: list[str] | None) -> dict[str, str]:
    """Domain key -> the entry as written. A leading ``@`` or ``.`` is ignored."""
    check_allowlist_arg(values, "allowlist_domains")
    out: dict[str, str] = {}
    for v in values or ():
        if v and v.strip():
            out.setdefault(_allowlist_key(v).lstrip("@."), v)
    return out


def _domain_of(entity_type: EntityType | str, value: str) -> str | None:
    """The domain an exemption rule would apply to, or None."""
    if entity_type not in _DOMAIN_BEARING:
        return None
    v = _allowlist_key(value)
    if "://" in v:
        return _url_host(v)
    if "@" in v:
        return v.rsplit("@", 1)[1].strip("<>[](),;:\"'")
    v = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", v)
    return v.split("/", 1)[0].split(":", 1)[0].strip("<>[](),;:\"'") or None


#: A URL's authority: after the scheme, up to "/", "?", "#" or a backslash,
#: which browsers read as "/".
_URL_AUTHORITY = re.compile(r"^[a-z][a-z0-9+.\-]*://([^/?#\\]*)")


def _url_host(url: str) -> str | None:
    """A URL's host, read as a browser reads it, the same in both SDKs.

    Not whatever follows its last "@": in
    "https://crm.example.com/c?ssn=…&contact=support@euredact.be" that is the
    query, and allowlist_domains=["euredact.be"] exempted the whole URL, the
    number in it included (rules-engine#152). Not ``urlsplit`` either, which
    reads "https://evil.com\\@euredact.be/" as euredact.be where a browser
    goes to evil.com, and disagreed with the TypeScript SDK on ports, IPv6
    brackets and international hosts (rules-engine#159). The host is kept as
    written, without IDNA encoding.
    """
    found = _URL_AUTHORITY.match(url)
    if found is None:
        return None
    host = found.group(1).rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    return host.strip(".") or None


def _matching_rule(
    det: Detection, slice_: str, allowed: dict[str, str], domains: dict[str, str]
) -> tuple[str, str] | None:
    """The (rule, kind) exempting this detection, or None.

    Both the original slice and the detection's own text are checked: the two
    differ when normalisation changed the document, and the cloud tier's text
    is whatever the service reported.
    """
    # The value as the patterns read it too (NFC, ASCII digits): an entry
    # "0612345678" is the full-width spelling of the same number
    # (rules-engine#159).
    for candidate in (slice_, det.text, normalize(det.text)[0]):
        if not candidate:
            continue
        rule = allowed.get(_allowlist_key(candidate))
        if rule is not None:
            return rule, "value"
        if det.entity_type in _SEPARATOR_INSENSITIVE:
            rule = allowed.get(_folded_key(candidate))
            if rule is not None:
                return rule, "value"
        host = _domain_of(det.entity_type, candidate)
        if host:
            for owned, entry in domains.items():
                if host == owned or host.endswith("." + owned):
                    return entry, "domain"
    return None


def _apply_allowlist(
    text: str,
    detections: list[Detection],
    allowed: dict[str, str],
    domains: dict[str, str],
) -> tuple[list[Detection], list[Exemption]]:
    """Split detections into those to redact and those the caller exempted.

    Whole span only: ``euredact.be`` as a *value* does not exempt
    ``joren@euredact.be``; that is what ``allowlist_domains`` is for.
    """
    if not allowed and not domains:
        return detections, []
    kept: list[Detection] = []
    exempted: list[Exemption] = []
    for d in detections:
        hit = _matching_rule(d, text[d.start : d.end], allowed, domains)
        if hit is None:
            kept.append(d)
        else:
            rule, kind = hit
            exempted.append(Exemption(
                entity_type=d.entity_type, start=d.start, end=d.end,
                text=text[d.start : d.end], rule=rule, rule_kind=kind))
    return kept, exempted


def _compile_allow_patterns(values: object) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """The caller's allow patterns, checked and compiled (rules-engine#221).

    Screened like a custom pattern: a pattern that can backtrack
    catastrophically would run on every detection of every call.
    """
    if values is None:
        return ()
    check_allowlist_arg(values, "allow_patterns")
    out = []
    for v in values:  # type: ignore[union-attr]
        if not isinstance(v, str):
            raise TypeError(f"allow_patterns entries must be strings, not {type(v).__name__}")
        _validate_custom_pattern(v)
        out.append((v, re.compile(v)))
    return tuple(out)


def _merged_patterns(
    a: tuple[tuple[str, re.Pattern[str]], ...], b: tuple[tuple[str, re.Pattern[str]], ...],
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """The instance's allow patterns and a call's, each once, in order."""
    seen = {p for p, _ in a}
    return a + tuple(x for x in b if x[0] not in seen)


def _apply_allow_patterns(
    text: str, detections: list[Detection],
    patterns: tuple[tuple[str, re.Pattern[str]], ...],
) -> tuple[list[Detection], list[Exemption]]:
    """Split off the detections whose whole text an allow pattern matches."""
    if not patterns:
        return detections, []
    kept: list[Detection] = []
    exempted: list[Exemption] = []
    for d in detections:
        value = text[d.start : d.end]
        rule = next((p for p, rx in patterns if rx.fullmatch(value)), None)
        if rule is None:
            kept.append(d)
        else:
            exempted.append(Exemption(
                entity_type=d.entity_type, start=d.start, end=d.end,
                text=value, rule=rule, rule_kind="pattern"))
    return kept, exempted


#: What is trimmed off what is left of a cloud span once an allowlisted value
#: is cut out of it: "acme nv, afdeling HR" leaves "afdeling HR".
_CUT_TRIM = frozenset(" \t\r\n,;:.-–—/|()[]{}\"'„“”«»")


def _cut_allowlisted(
    text: str, detections: list[Detection], allowed: dict[str, str],
) -> tuple[list[Detection], list[Exemption]]:
    """Cut every allowlisted value out of the cloud tier's spans.

    The allowlist matches a detection whole, which suits the rules engine: its
    spans are shaped like the values they find. The model's are not. It
    returns "ACME NV Brussel" or "Praktijk Dr. Peeters", and the allowlisted
    "ACME NV" inside it was masked with the rest (rules-engine#141). An
    allowlisted value is never masked, so it is cut out of a span that
    contains it, as a whole word, and the rest stays masked under the span's
    type: "ACME NV [ORGANISATION_NAME]". Masking the rest is the safe
    direction. The cut is recorded as a "value" exemption.
    """
    if not allowed:
        return detections, []
    patterns = [
        (entry, re.compile(r"(?<!\w)" + re.escape(unicodedata.normalize("NFC", entry.strip()))
                           + r"(?!\w)", re.IGNORECASE))
        for entry in sorted(set(allowed.values()), key=lambda e: (-len(e.strip()), e))
    ]
    kept: list[Detection] = []
    exempted: list[Exemption] = []
    for d in detections:
        cuts: list[tuple[int, int, str]] = []
        for entry, pattern in patterns:
            for m in pattern.finditer(text, d.start, d.end):
                if not any(m.start() < e and s < m.end() for s, e, _ in cuts):
                    cuts.append((m.start(), m.end(), entry))
        if not cuts:
            kept.append(d)
            continue
        pos = d.start
        for start, end, entry in sorted(cuts) + [(d.end, d.end, "")]:
            a, b = pos, start
            while a < b and text[a] in _CUT_TRIM:
                a += 1
            while b > a and text[b - 1] in _CUT_TRIM:
                b -= 1
            if any(ch.isalnum() for ch in text[a:b]):
                kept.append(replace(d, start=a, end=b, text=text[a:b]))
            if entry:
                exempted.append(Exemption(
                    entity_type=d.entity_type, start=start, end=end,
                    text=text[start:end], rule=entry, rule_kind="value"))
            pos = end
    return kept, exempted


def normalize_exclude_types(
    values: object, custom_names: set[str] | frozenset[str] = frozenset(),
    param: str = "exclude_types",
) -> frozenset[str]:
    """The entity types a caller asked to leave in the text, by canonical name.

    Names are matched case-insensitively and legacy names resolve (``IBAN`` is
    ``BANK_ACCOUNT``, ``CREDENTIAL`` is ``SECRET``). A custom pattern's name
    counts once it is registered. Anything else raises: a typo in a type that
    was meant to be switched off would otherwise switch nothing off, and a
    typo in one meant to stay on is invisible until a document leaks
    (rules-engine#125).
    """
    if values is None:
        return frozenset()
    check_allowlist_arg(values, param)
    out: set[str] = set()
    for v in values:  # type: ignore[union-attr]
        if isinstance(v, EntityType):
            out.add(v.value)
            continue
        if not isinstance(v, str):
            raise TypeError(f"{param} entries must be type names, not {type(v).__name__}")
        if v in custom_names:
            out.add(v)
            continue
        try:
            out.add(EntityType(v.strip().upper()).value)
        except ValueError:
            known = sorted(t.value for t in EntityType)
            raise ValueError(
                f"unknown entity type {v!r} in {param}. Known types: "
                f"{', '.join(known)}"
                + (f"; custom patterns: {', '.join(sorted(custom_names))}"
                   if custom_names else "")) from None
    return frozenset(out)


def _apply_type_exclusion(
    text: str, detections: list[Detection], excluded: frozenset[str],
) -> tuple[list[Detection], list[Exemption]]:
    """Split off the detections of the types the caller excluded.

    Applied to each span's *final* type, after ranking. Dropping the candidates
    of an excluded type before ranking would let the next-best type claim the
    same span: "NHS Number: 5556953627" fits the Austrian SVNr check too, and
    excluding HEALTH_INSURANCE would have re-masked it as SSN.
    """
    if not excluded:
        return detections, []
    kept: list[Detection] = []
    exempted: list[Exemption] = []
    for d in detections:
        name = _type_label(d.entity_type)
        if name in excluded:
            exempted.append(Exemption(
                entity_type=d.entity_type, start=d.start, end=d.end,
                text=text[d.start : d.end], rule=name, rule_kind="type"))
        else:
            kept.append(d)
    return kept, exempted


def _exempt(
    text: str, detections: list[Detection], allowed: dict[str, str],
    domains: dict[str, str], excluded: frozenset[str],
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = (),
) -> tuple[list[Detection], list[Exemption]]:
    """Allowlist and allow patterns first, then excluded types; in text order."""
    detections, by_value = _apply_allowlist(text, detections, allowed, domains)
    detections, by_pattern = _apply_allow_patterns(text, detections, patterns)
    detections, by_type = _apply_type_exclusion(text, detections, excluded)
    exempted = by_value + by_pattern + by_type
    if sum(map(bool, (by_value, by_pattern, by_type))) > 1:
        exempted.sort(key=lambda e: (e.start, -e.end))
    return detections, exempted


#: Characters a token suffix is drawn from. No vowels (and no Y), so a suffix
#: never spells a word; no 0/1/I/O, so it survives being read back by a person;
#: no underscore, so the type prefix stays unambiguous. A, E, U and Y were in it
#: until rules-engine#55, against this comment: "POSTAL_CODE_KENE".
TOKEN_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ23456789"
TOKEN_SUFFIX_LENGTH = 4
_TOKEN_MAX_DRAWS = 100

#: Suffix length of a keyed token (``redact(tokenize=True, token_key=...)``,
#: rules-engine#210). A random token re-draws on a collision; a keyed one
#: cannot without depending on the rest of the document, so it is long enough
#: never to need to: 28**12 is about 2.3e17, against about 615,000 for four.
KEYED_TOKEN_SUFFIX_LENGTH = 12
#: Separates this derivation from any other use of the same key; versioned so
#: a future change cannot silently re-map existing tokens.
_KEYED_TOKEN_DOMAIN = b"euredact-token-v1\x00"
#: Length of a keyed person form's tag (rules-engine#233). Two forms of one
#: person deriving one tag would raise; 26**5 is about 11.9 million, so a
#: person with five forms meets that about once in 1.2 million.
PERSON_FORM_TAG_LENGTH = 5
_PERSON_FORM_ALPHABET = "abcdefghijklmnopqrstuvwxyz"
_PERSON_FORM_DOMAIN = b"euredact-person-form-v1\x00"
_MIN_TOKEN_KEY_BYTES = 16


def token_key_bytes(key: str | bytes) -> bytes:
    """*key* as bytes (a ``str`` is UTF-8), refused if shorter than 16 bytes."""
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray, memoryview)):
        raw = bytes(key)
    else:
        raise TypeError(f"token_key must be str or bytes, not {type(key).__name__}")
    if len(raw) < _MIN_TOKEN_KEY_BYTES:
        raise ValueError(
            f"token_key must be at least {_MIN_TOKEN_KEY_BYTES} bytes: a short key "
            "makes the tokens guessable from a dictionary of candidate values")
    return raw


def _utf8(text: str) -> bytes:
    """UTF-8 exactly as JavaScript's TextEncoder writes it: a surrogate pair is
    one character, a lone surrogate U+FFFD. Both SDKs hash these bytes, so a
    keyed token is the same in either (rules-engine#210)."""
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace").encode("utf-8")


def keyed_token_suffix(key: bytes, entity_type: str, value: str) -> str:
    """The suffix of the keyed token for *value* of *entity_type*.

    HMAC-SHA256 over ``euredact-token-v1 \\0 TYPE \\0 value``, read byte by byte
    into :data:`TOKEN_ALPHABET` by rejection sampling: a byte under 252 (the
    largest multiple of 28) picks ``byte % 28``, others are skipped, so every
    character is equally likely. Further blocks append a counter byte.
    """
    return _keyed_chars(key, _KEYED_TOKEN_DOMAIN, entity_type, value,
                        TOKEN_ALPHABET, KEYED_TOKEN_SUFFIX_LENGTH)


def keyed_form_tag(key: bytes, entity_type: str, value: str) -> str:
    """The lower-case tag of *value* as a keyed person form (rules-engine#233).

    Derived as :func:`keyed_token_suffix` is, under its own domain
    ``euredact-person-form-v1``, into ``a``-``z``: the same key and form give
    the same tag in every call, so a token never stands for two forms.
    """
    return _keyed_chars(key, _PERSON_FORM_DOMAIN, entity_type, value,
                        _PERSON_FORM_ALPHABET, PERSON_FORM_TAG_LENGTH)


def _keyed_chars(key: bytes, domain: bytes, entity_type: str, value: str,
                 alphabet: str, length: int) -> str:
    message = domain + _utf8(entity_type) + b"\x00" + _utf8(value)
    size = len(alphabet)
    limit = 256 - 256 % size
    chars: list[str] = []
    block = 0
    while len(chars) < length:
        digest = hmac.new(key, message + bytes([block]), hashlib.sha256).digest()
        for byte in digest:
            if byte < limit:
                chars.append(alphabet[byte % size])
                if len(chars) == length:
                    break
        block += 1
    return "".join(chars)


def _type_label(entity_type: EntityType | str) -> str:
    return entity_type.value if isinstance(entity_type, EntityType) else entity_type


def _form_letter(n: int) -> str:
    """The letter of a person's *n*-th form: a ... z, then aa, ab, ...

    Lower case, so it can never be read as part of the id, whose alphabet is
    upper case and digits.
    """
    letters = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        letters = chr(ord("a") + r) + letters
    return letters


class TokenMapper:
    """Maps each distinct PII value in one call to a reversible token.

    A token is ``TYPE_XXXX``: the entity type, then :data:`TOKEN_SUFFIX_LENGTH`
    random characters from :data:`TOKEN_ALPHABET`. The same value gets the same
    token within the call, so relationships survive; across calls it gets a
    different one, so two tokenized documents never reveal a shared value.

    Nothing is kept beyond the call. The mapping goes to the caller in
    :attr:`RedactResult.tokens`, and only the caller can turn it back into
    text with :func:`restore`.

    Tokens are also kept clear of any token-shaped string already in the
    document. A caller that redacts an LLM's reply to a tokenized prompt has
    exactly such a document, and a fresh token colliding with an old one would
    make :func:`restore` put the wrong value back.

    With a *key* the token is derived instead of drawn, ``TYPE_`` plus
    :data:`KEYED_TOKEN_SUFFIX_LENGTH` characters (:func:`keyed_token_suffix`):
    the same key, type and value give the same token in every call and in
    both SDKs (rules-engine#210). A keyed token found already in the document
    is the same value's, so it is no collision. Two different values deriving
    one token would be, and raise instead of being merged.

    A span the service marked as one person (:attr:`Detection.entity`) is
    labelled by the person, not by the value: one id, then a lower-case letter
    per surface form in order of first appearance, ``PERSON_NAME_K7Q2a`` for
    "Jānis Bērziņš" and ``PERSON_NAME_K7Q2b`` for "Jāņa". A reader sees one
    person, and :func:`restore` puts each exact form back. The bare id is in
    the mapping too, for the first form, so a reply that drops the letter
    still restores. With a *key*, the id is derived from the person's first
    form and each form's letters from the form itself
    (:func:`keyed_form_tag`), so a token means the same form in every call
    and mappings from several calls can be merged (rules-engine#233).
    """

    def __init__(self, text: str, detections: list[Detection], key: bytes | None = None,
                 *, group_names: bool = True) -> None:
        self._key = key
        # With group_names off, the service's person numbers are ignored and
        # every value gets its own token, as before rules-engine#233.
        self._group = group_names
        self._by_value: dict[str, str] = {}
        self._tokens: dict[str, str] = {}
        self._taken: set[str] = set()
        types = {_type_label(d.entity_type) for d in detections}
        if types:
            shaped = re.compile(
                "(?:" + "|".join(re.escape(t) for t in sorted(types)) + ")"
                f"_[{TOKEN_ALPHABET}]{{{TOKEN_SUFFIX_LENGTH}}}"
            )
            self._taken.update(m.group(0) for m in shaped.finditer(text))
        # One id per person, and its forms lettered in order of first
        # appearance. Labels are asked for right to left, so the order is
        # fixed here rather than by the calls.
        self._person_id: dict[tuple[str, int], str] = {}
        self._letters: dict[str, dict[str, str]] = {}
        for d in sorted(detections, key=lambda d: (d.start, -d.end)):
            if d.entity is not None and self._group:
                self._person_form(d, text[d.start:d.end])

    def _person_form(self, det: Detection, value: str) -> str:
        """The token of *value* as a form of the person *det* belongs to."""
        label = _type_label(det.entity_type)
        person = (label, det.entity)
        base = self._person_id.get(person)  # type: ignore[arg-type]
        if base is None:
            if self._key is not None:
                base = f"{label}_{keyed_token_suffix(self._key, label, value)}"
                if self._tokens.get(base, value) != value:
                    raise RuntimeError(
                        f"two different {label} values derived the same keyed token")
            else:
                base = self._draw(label + "_")
            self._person_id[person] = base  # type: ignore[index]
            self._tokens.setdefault(base, value)
        letters = self._letters.setdefault(base, {})
        letter = letters.get(value)
        if letter is None:
            if self._key is None:
                letter = _form_letter(len(letters))
            else:
                letter = keyed_form_tag(self._key, label, value)
                if letter in letters.values():
                    raise RuntimeError(
                        f"two forms of one {label} derived the same keyed tag")
            letters[value] = letter
            self._tokens[base + letter] = value
        return base + letter

    def _draw(self, prefix: str) -> str:
        """A fresh random token with *prefix*, clear of every token taken."""
        for _ in range(_TOKEN_MAX_DRAWS):
            token = prefix + "".join(
                secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_SUFFIX_LENGTH))
            if token not in self._taken:
                self._taken.add(token)
                return token
        raise RuntimeError(
            f"could not mint a unique token with prefix {prefix!r} "
            f"after {_TOKEN_MAX_DRAWS} draws")

    def get_token(self, det: Detection, value: str) -> str:
        """Return the token for *value*, minting one on first sight."""
        if det.entity is not None and self._group:
            return self._person_form(det, value)
        token = self._by_value.get(value)
        if token is None and self._key is not None:
            label = _type_label(det.entity_type)
            token = f"{label}_{keyed_token_suffix(self._key, label, value)}"
            if self._tokens.get(token, value) != value:
                # Never put either value in the message.
                raise RuntimeError(
                    f"two different {label} values derived the same keyed token")
            self._by_value[value] = token
            self._tokens[token] = value
        elif token is None:
            token = self._draw(_type_label(det.entity_type) + "_")
            self._by_value[value] = token
            self._tokens[token] = value
        return token

    def person_token(self, entity: int) -> str | None:
        """The token of the person *entity*, without a form letter; None for
        a person no span labelled."""
        return self._person_id.get((_type_label(EntityType.PERSON_NAME), entity))

    @property
    def tokens(self) -> dict[str, str]:
        """Token -> original value, for :attr:`RedactResult.tokens`."""
        return self._tokens


#: What ``POST /v1/people/group`` accepts (rules-engine#233).
_GROUP_MAX_NAMES = 2_000
_GROUP_MAX_NAME_CHARS = 200


def _number_people_over_parts(body: dict, client: object | None = None
                              ) -> tuple[list[int], list[Person]] | None:
    """Number the people of a document sent in parts over the whole document.

    Each part numbers its own people. *body* has a row per (part, name) with
    the part's number for it (:func:`euredact.cloud.chunking.people_request`);
    ``POST /v1/people/group`` keeps each part's grouping and joins the parts,
    and answers one number per row (rules-engine#247), and the people of the
    document by name (rules-engine#248). A gateway that refuses
    the parts (422), or more rows than the endpoint takes, gets the distinct
    names alone, numbered as the service numbers a document sent whole
    (rules-engine#233). When that fails too (a gateway without the endpoint, an
    error after retries, too many names) the answer is None: the person spans
    get no number, so they are labelled by exact text, with a warning.
    """
    from euredact.cloud.client import CloudClient, CloudError

    rows = body["names"]
    names = list(dict.fromkeys(rows))
    if len(names) > _GROUP_MAX_NAMES or any(len(n) > _GROUP_MAX_NAME_CHARS for n in names):
        reason = (f"over {_GROUP_MAX_NAMES} names, or a name over "
                  f"{_GROUP_MAX_NAME_CHARS} characters")
    else:
        try:
            with (nullcontext(client) if client is not None else CloudClient()) as cloud:
                if len(rows) <= _GROUP_MAX_NAMES:
                    try:
                        got = cloud.group_people(rows, parts=body["parts"], groups=body["groups"],
                                                 bases=body.get("bases"))
                        return list(got.entity), list(got.people)
                    except CloudError as exc:
                        if exc.status != 422:
                            raise
                got = cloud.group_people(names)
                number = dict(zip(names, got.entity))
                return [number[n] for n in rows], list(got.people)
        except CloudError as exc:
            reason = str(exc)
    # Here from EuRedact.redact via chunking.run and its merge.
    warnings.warn(
        f"euredact: the people of a document sent in parts could not be "
        f"numbered across the parts ({reason}); its names are labelled by "
        f"exact text", stacklevel=6)
    return None


#: Where restore splits a text into sentences (rules-engine#248): at a line
#: break, and at whitespace after ``.``, ``!`` or ``?``. Deterministic rather
#: than linguistic -- it only has to cut the reply and the redacted text alike.
#: ASCII whitespace only, as the TypeScript SDK splits.
_WS = " \t\n\r\f\v"
_SENTENCE_BREAK = re.compile(r"(?<=[.!?])[ \t\n\r\f\v]+|\r\n|\n|\r")
_FORM_LETTERS = re.compile(r"[a-z]+$")


def _sentences(text: str) -> list[str]:
    """*text* cut into sentences and the breaks between them, alternately:
    joined again they are *text*."""
    out, pos = [], 0
    for m in _SENTENCE_BREAK.finditer(text):
        out += [text[pos:m.start()], m.group(0)]
        pos = m.end()
    return out + [text[pos:]]


def _person_names(tokens: Mapping[str, str], people: object) -> dict[str, str]:
    """Each person token's name: its person's, from the service, or else the
    fullest form the text writes (most words, the first on a tie). A person's
    tokens are its id and the id with a form letter; every token of a person
    maps to the one name."""
    ids = {}
    for token in tokens:
        bare = _FORM_LETTERS.sub("", token)
        if bare != token and bare in tokens:
            ids.setdefault(bare, []).append(token)
    named = {p.token: p.name for p in (people or ()) if getattr(p, "token", None) in ids}
    out = {}
    for bare, forms in ids.items():
        name = named.get(bare)
        if name is None:
            values = [tokens[t] for t in forms]
            name = max(values, key=lambda v: (len(v.split()), -values.index(v)))
        for t in (bare, *forms):
            out[t] = name
    return out


def restore(text: str, tokens: Mapping[str, str] | RedactResult) -> str:
    """Put the original values back into *text*.

    *text* is what came back from wherever the redacted text went --
    typically the reply an LLM wrote to the tokenized prompt. Every
    occurrence of every token is replaced; a token an LLM glued to other
    characters (``EMAIL_K7Q2s``) is still restored, since leaving a token
    behind is the worse failure.

    The second argument is one of two things:

    - the :class:`RedactResult` of the ``redact(tokenize=True)`` call the text
      derives from. A sentence of *text* that the redacted text has word for
      word gets each value back exactly as it was. In a sentence the reply
      changed, a person's tokens -- whichever form each stood for -- all
      become the person's full name (:attr:`RedactResult.people`), or, when
      the service named no one, the fullest form the document writes. A model
      cannot know which form of a name fits a sentence it wrote itself
      (rules-engine#248).
    - its :attr:`RedactResult.tokens` alone, as stored apart: every token gets
      its exact value back, wherever it stands.

    Either way, tokens are found in any case (``person_name_lk8sa``), and a
    person's id followed by form letters the tokens do not have
    (``PERSON_NAME_LK8Sz``) becomes the person's full name, as in a sentence
    the reply changed, letters and all (rules-engine#295).

    Sentences are cut at line breaks and after ``.``, ``!`` or ``?`` followed
    by whitespace, in both texts alike, and compared with their surrounding
    whitespace trimmed.
    """
    redacted = getattr(tokens, "redacted_text", None)
    people = getattr(tokens, "people", None)
    mapping: Mapping[str, str] = tokens.tokens if isinstance(tokens, RedactResult) else tokens
    if not mapping:
        return text
    names = _person_names(mapping, people)
    # A person's id followed by form letters it does not have (a model
    # changed or added one) is the person all the same (rules-engine#295).
    bare_ids = sorted((t for t in names if not _FORM_LETTERS.search(t)), key=len, reverse=True)
    # Longest first so a token that is a prefix of another (custom pattern
    # names allow it) cannot be matched short; an id with unknown letters
    # comes after the id's own forms and before the id alone. Any case
    # matches, since a model may change it (rules-engine#295). The
    # replacement is a callable so backslashes and group references in the
    # original values are literal.
    alternatives = [(len(t), re.escape(t)) for t in mapping]
    alternatives += [(len(b) + 0.5, re.escape(b) + "[a-z]+") for b in bare_ids]
    pattern = re.compile("|".join(a for _, a in sorted(alternatives, key=lambda a: -a[0])),
                         re.IGNORECASE)
    by_lower: dict[str, str] = {}
    for t in mapping:
        by_lower.setdefault(t.lower(), t)

    def value(found: str, values: Mapping[str, str]) -> str:
        token = found if found in mapping else by_lower.get(found.lower())
        if token is not None:
            return values[token]
        low = found.lower()
        return names[next(b for b in bare_ids if low.startswith(b.lower()))]

    if not names or not isinstance(redacted, str):
        return pattern.sub(lambda m: value(m.group(0), mapping), text)
    kept = {s.strip(_WS) for s in _sentences(redacted)[::2]}
    pieces = _sentences(text)
    for i in range(0, len(pieces), 2):
        sentence = pieces[i]
        values = mapping if sentence.strip(_WS) in kept else {**mapping, **names}
        pieces[i] = pattern.sub(lambda m, v=values: value(m.group(0), v), sentence)
    return "".join(pieces)


class EuRedact:
    """Main EuRedact SDK orchestrator."""

    DEFAULT_MAX_INPUT_LENGTH = 10_485_760  # ~10 MB of text

    def __init__(
        self,
        *,
        max_input_length: int = DEFAULT_MAX_INPUT_LENGTH,
        allowlist: list[str] | None = None,
        allowlist_domains: list[str] | None = None,
        allow_patterns: list[str] | None = None,
        exclude_types: list[str] | None = None,
        mask_style: str | None = None,
        mask_char: str | None = None,
        replacement: Callable[[Detection], str] | None = None,
        cloud_client: object | None = None,
    ) -> None:
        """
        Args:
            max_input_length: Longest document ``redact`` accepts, in characters.
            allowlist: Values never to redact, for every call on this instance
                -- an organisation's own name, its own addresses. Merged with
                the per-call ``allowlist``. Matched whole, case-insensitively.
            allow_patterns: Regular expressions; a detection whose whole text
                matches one is never redacted, for every call on this
                instance. Merged with the per-call value (rules-engine#221).
            allowlist_domains: Domains whose addresses are never redacted, e.g.
                ``["acme.be"]``. Applies to EMAIL and URL only, and covers
                subdomains. Merged with the per-call value.
            exclude_types: Entity types never reported or masked, for every
                call on this instance, e.g. ``["JOB_TITLE",
                "FINANCIAL_AMOUNT"]`` for a taxonomy without them. Merged with
                the per-call value. Each excluded detection is reported in
                ``RedactResult.exempted``. Unknown names raise.
            mask_style, mask_char, replacement: The default replacement for
                every call on this instance; see :meth:`redact`. A per-call
                value overrides each (rules-engine#218).
            cloud_client: The client cloud mode sends through, for every call
                on this instance: ``CloudClient(config)`` gives the instance a
                key and endpoint of its own, so one process can serve several
                accounts. Anything with ``redact(text, country=...,
                idempotency_key=...)`` and ``group_people(names, parts=None,
                groups=None)`` will do. The
                instance does not close it. Default: a ``CloudClient`` per call,
                from :func:`euredact.configure` (rules-engine#242).
        """
        self._cloud_client = cloud_client
        self._engine = RuleEngine()
        self._cache = ResultCache()
        self._referential_mapper = ReferentialMapper()
        self._max_input_length = max_input_length
        self._allowlist = _normalize_allowlist(allowlist)
        self._allowlist_domains = _normalize_domains(allowlist_domains)
        self._allow_patterns = _compile_allow_patterns(allow_patterns)
        self._custom_names: set[str] = set()
        self._exclude_types = normalize_exclude_types(exclude_types)
        _check_masking(mask_style, mask_char, replacement)
        self._mask_style = mask_style
        self._mask_char = mask_char
        self._replacement = replacement

    def add_custom_pattern(
        self, name: str, pattern: str,
        validator: str | Callable[[str], bool] | None = None,
        context: list[str] | None = None,
    ) -> None:
        """Register a custom regex pattern detected as *name*.

        *validator*, optional, filters its matches inside the engine: a
        built-in validator's name (``"luhn"``, ``"iban"``, ...) or a function
        that takes the matched text and returns whether it is one. A rejected
        match leaves its span to the built-in patterns; an accepted one ranks
        as validated. A function that raises keeps the match, and warns once.

        *context*, optional, gates the pattern on a nearby label: a match is
        kept only with one of these words within 150 characters of it, or in
        its column header, compared case-insensitively.
        """
        self._engine.add_custom_pattern(name, pattern, validator, context)
        self._custom_names.add(name)
        self._cache.clear()

    def remove_custom_pattern(self, name: str) -> bool:
        """Remove every custom pattern registered as *name*.

        Returns whether anything was removed; the result cache is cleared when
        something was (rules-engine#223).
        """
        removed = self._engine.remove_custom_pattern(name)
        if removed:
            self._custom_names.discard(name)
            self._cache.clear()
        return removed

    def custom_patterns(self) -> list[CustomPattern]:
        """The custom patterns registered on this instance, in the order added."""
        return [
            CustomPattern(
                name=str(p.entity_type), pattern=p.pattern, validator=p.validator,
                context=tuple(p.context_keywords) if p.requires_context else None)
            for p in self._engine.custom_patterns()
        ]

    def clear(self) -> None:
        """Clear the result cache and referential integrity mappings.

        Call this in long-running processes to free PII from memory.
        The cache and mapper will be rebuilt as new texts are processed.
        """
        self._cache.clear()
        self._referential_mapper.clear()

    def _label_for(
        self, referential_integrity: bool, token_mapper: TokenMapper | None
    ) -> Callable[[Detection, str], str]:
        """The label function for one call, given its output options."""
        if token_mapper is not None:
            return token_mapper.get_token
        if referential_integrity:
            mapper = self._referential_mapper
            # Keyed on the value as the patterns read it (NFC, ASCII digits):
            # a detection's text is the document's, and "josé" written
            # decomposed and composed is one value (rules-engine#159).
            return lambda det, _slice: mapper.get_label(normalize(det.text)[0], det.entity_type)
        return lambda det, _slice: f"[{_type_label(det.entity_type)}]"

    def redact(
        self,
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
        chunking: object = "auto",
    ) -> RedactResult:
        """Redact PII from text. Main entry point.

        Args:
            countries: Scope. Detections attributed elsewhere are flagged
                ``out_of_scope``, never dropped, and this also acts as a prior
                when resolving which national scheme owns an ambiguous value.
            country_hint: A prior only. Helps resolve ambiguity without
                narrowing scope or flagging anything out of scope. Neither
                argument gates what is looked for — see
                ``tests/test_invariant_generation.py``.
            context: Shares country evidence across the chunks of one
                document, so a chunk carrying no country signal of its own is
                still scored against what the rest of the document showed.
                Pass the same object for every chunk, with *chunk_offset* set
                to where the chunk starts in the whole document.
            chunk_offset: Offset of this chunk within the document. Used only
                to rebase spans recorded in *context*; the returned detections
                are always relative to *text*.
            detect_dates: Include date-of-birth / date-of-death detections.
                Off by default — bare dates without strong indicators are
                better handled by the cloud LLM tier. When True, the rule
                engine applies keyword and structural (JSON/CSV header)
                checks before emitting a date detection.
            tokenize: Replace each value with a reversible token
                (``EMAIL_K7Q2``) and return the token -> value mapping in
                ``RedactResult.tokens``; see :func:`restore`. Tokens are unique
                to the call. Cannot be combined with *referential_integrity*.
            token_key: With *tokenize*, derive each token from this secret
                (``str`` or ``bytes``, at least 16 bytes) instead of drawing
                it: the same key, type and value give the same token in every
                call and in both SDKs, ``TYPE_`` plus 12 characters. Keep the
                key secret: with it, a dictionary of candidate values can be
                tested against the tokens. Never stored on the result.
            group_names: With *tokenize*, one person's names share one token
                id, a letter per form (``PERSON_NAME_K7Q2a``, ``..._K7Q2b``),
                when the cloud service numbers them (``Detection.entity``).
                ``False`` gives every exact text its own token, as before
                1.2.0: for legal or audit work, where two people under one id
                is unacceptable and a few unjoined variants are fine, or for a
                downstream that expects one token per exact form. Default
                ``True`` (rules-engine#233).
            allowlist: Values never to redact, matched whole and
                case-insensitively against each detection. Merged with the
                instance's allowlist.
            allow_patterns: Regular expressions (Python ``re`` syntax); a
                detection whose whole text, as written in the document,
                matches one is left in the text and reported in
                ``RedactResult.exempted`` (``rule_kind="pattern"``). Screened
                for catastrophic backtracking like a custom pattern. Merged
                with the instance's list.
            exclude_types: Entity types to leave in the text: neither in
                ``detections`` nor masked, and each such detection reported in
                ``RedactResult.exempted`` (``rule_kind="type"``). Names are
                case-insensitive and legacy names resolve; unknown names raise.
                Merged with the instance's list. Default: nothing excluded.
                In ``mode="cloud"`` an excluded rules type is still masked in
                the text sent to the service -- this decides what comes back,
                not what may leave.
            mask_style: What replaces a detected value: ``"label"`` (the
                default, ``[EMAIL]``), ``"mask"`` (an identifier, such as a
                card, account, phone or ID number, in its own format with every
                letter and digit replaced by *mask_char*: ``**** **** ****``;
                any other value as ``*****``, or ``*****@***.**`` for an e-mail
                address, whatever its length) or ``"partial"`` (as ``"mask"``,
                showing the last four letters or digits of an identifier that
                has at least eight: ``BE** **** **** 7034``). Not reversible;
                cannot be combined with *tokenize* or *referential_integrity*
                (rules-engine#218, #293).
            mask_char: The character ``"mask"`` and ``"partial"`` write;
                default ``"*"``.
            replacement: A function of the :class:`Detection` returning the
                text to write in its place; overrides *mask_style*. Disables
                the result cache, since the function may not be deterministic.
            idempotency_key: ``mode="cloud"`` only. Sent as the request's
                ``Idempotency-Key``: the same key returns the same job instead
                of running (and billing) the document again, which is what a
                caller retrying after its own timeout needs. One is generated
                per call when omitted.
            chunking: ``mode="cloud"`` only. A document over the service's
                input cap is split, sent in parts and merged into one result
                (``"auto"``, the default; ``cloud.chunks`` lists the parts).
                ``"off"`` sends it whole, so an oversized one raises
                ``TooLargeError``. A :class:`~euredact.cloud.chunking.Chunking`
                sets the part size, overlap, splitter, concurrency and limits
                (rules-engine#183).
        """
        # Step 0: argument and input-size guards. The country check runs here
        # as well as in the engine so that a bare string is rejected before any
        # work happens, and on every entry point that funnels through redact().
        check_country_arg(countries, "countries")
        check_country_arg(country_hint, "country_hint")
        if tokenize and referential_integrity:
            raise ValueError(
                "tokenize and referential_integrity are two label schemes for "
                "the same spans; pass one of them")
        if token_key is not None:
            if not tokenize:
                raise ValueError("token_key applies to tokenize=True only")
            token_key = token_key_bytes(token_key)
        if not group_names and not tokenize:
            raise ValueError("group_names applies to tokenize=True only")
        # A call's mask_char needs a style to apply to: its own, or the instance's.
        _check_masking(mask_style if mask_style is not None else self._mask_style,
                       mask_char, replacement)
        masking = _masker(
            mask_style if mask_style is not None else self._mask_style,
            mask_char if mask_char is not None else self._mask_char,
            replacement if replacement is not None else self._replacement)
        if masking is not None and (tokenize or referential_integrity):
            raise ValueError(
                "mask_style and replacement choose the replacement themselves; "
                "they cannot be combined with tokenize or referential_integrity")
        allowed = {**self._allowlist, **_normalize_allowlist(allowlist)}
        domains = {**self._allowlist_domains, **_normalize_domains(allowlist_domains)}
        patterns = _merged_patterns(self._allow_patterns, _compile_allow_patterns(allow_patterns))
        excluded = self._exclude_types | normalize_exclude_types(
            exclude_types, self._custom_names)

        if mode == "cloud":
            return self._redact_cloud(
                text, countries=countries, country_hint=country_hint,
                context=context, chunk_offset=chunk_offset,
                referential_integrity=referential_integrity, tokenize=tokenize,
                token_key=token_key,
                group_names=group_names,
                allowed=allowed, domains=domains, excluded=excluded, patterns=patterns,
                masking=masking, cache=cache, idempotency_key=idempotency_key, chunking=chunking,
            )
        if chunking != "auto":
            raise ValueError(
                "chunking applies to mode='cloud' only: a rules-only redaction "
                "sends nothing to split")
        if idempotency_key is not None:
            raise ValueError(
                "idempotency_key applies to mode='cloud' only: a rules-only "
                "redaction makes no request to deduplicate")
        if mode != "rules":
            raise ValueError(
                f"unknown mode {mode!r}: expected 'rules' or 'cloud'")

        return self._redact_rules(
            text, countries=countries, country_hint=country_hint,
            context=context, chunk_offset=chunk_offset,
            referential_integrity=referential_integrity, tokenize=tokenize,
            token_key=token_key,
            group_names=group_names,
            allowed=allowed, domains=domains, excluded=excluded, patterns=patterns,
            masking=masking, detect_dates=detect_dates, cache=cache,
        )

    def _redact_rules(
        self,
        text: str,
        *,
        countries: list[str] | None,
        country_hint: list[str] | None,
        context: DocumentContext | None,
        chunk_offset: int,
        referential_integrity: bool,
        tokenize: bool,
        token_key: bytes | None = None,
        group_names: bool = True,
        allowed: dict[str, str],
        domains: dict[str, str],
        detect_dates: bool,
        cache: bool,
        excluded: frozenset[str] = frozenset(),
        patterns: tuple[tuple[str, re.Pattern[str]], ...] = (),
        masking: _Masking | None = None,
    ) -> RedactResult:
        """The local pipeline: normalise, detect, exempt, mask."""
        if len(text) > self._max_input_length:
            raise ValueError(
                f"Input text length ({len(text):,} chars) exceeds the maximum "
                f"({self._max_input_length:,} chars). Split the input or "
                f"increase max_input_length when constructing EuRedact."
            )

        # Step 1: Normalize
        normalized_text, offset_mapping = normalize(text)

        # Step 2: Check cache
        countries_tuple = tuple(sorted(c.upper() for c in countries)) if countries else ("ALL",)
        # country_hint changes attribution, so it must key the cache too.
        hint_key = ",".join(sorted(c.upper() for c in country_hint)) if country_hint else ""
        # referential_integrity changes the labels, not the spans, so a cached
        # bracketed result is the wrong answer for a labelled call on the same
        # text — it has to key the cache too.
        # JSON rather than a joined string: an entry may itself contain the
        # separator, and two different lists must never share a key.
        allow_key = json.dumps(sorted(allowed)) if allowed else ""
        if domains:
            allow_key += "|dom=" + json.dumps(sorted(domains))
        if excluded:
            allow_key += "|excl=" + json.dumps(sorted(excluded))
        if patterns:
            allow_key += "|pat=" + json.dumps([p for p, _ in patterns])
        if masking is not None:
            # A caller's function may not be deterministic, so its output is
            # never reused; a style is keyed like any other output option.
            if masking.key is None:
                cache = False
            else:
                allow_key += "|mask=" + masking.key
        # The BIC registry decides which BICs are valid, so a new one must not
        # be answered from results computed under the old (rules-engine#150).
        cache_mode = (f"rules|dates={detect_dates}|hint={hint_key}|ri={referential_integrity}"
                      f"|tok={tokenize}|allow={allow_key}|bic={registry_generation()}")
        # A context makes the result depend on evidence from other chunks, so
        # the text no longer identifies the result. Caching is disabled rather
        # than keyed on the context, whose contents change as chunks arrive.
        if context is not None:
            cache = False
        # Tokens are minted per call and the mapping is the caller's only copy.
        # A cached tokenized result gave a second call on the same text the
        # same tokens, linking the two, and kept the mapping on the instance
        # (rules-engine#177). Neither looked up nor stored.
        if tokenize:
            cache = False
        if cache:
            # The text as given, not as normalised: the result is built from
            # it, so an NFD and an NFC spelling of one document are two entries.
            # Keyed on the normalised text, the second was answered with the
            # first one's redacted text and offsets (rules-engine#150).
            cache_key = self._cache.key(text, countries_tuple, cache_mode)
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached

        # Steps 3-6: Rule engine detection
        detections, evidence, country_scores = self._engine.detect_with_evidence(
            normalized_text, countries, country_hint,
            prior_evidence=context.evidence() if context is not None else None,
        )
        if context is not None:
            context.add(evidence, chunk_offset)

        # Map offsets back to the original text, and report what it says there:
        # a detection's text is the document's, full-width digits and NFD
        # included, not the normalised form the patterns read (rules-engine#150).
        if normalized_text != text:
            # replace() rather than a field-by-field rebuild, which silently
            # dropped any new field (out_of_scope, country_confidence) on
            # exactly the inputs that need normalising.
            if offset_mapping is not None:
                detections = [
                    replace(
                        d,
                        start=map_offset_to_original(d.start, offset_mapping),
                        end=map_offset_to_original(d.end, offset_mapping),
                    )
                    for d in detections
                ]
            detections = [replace(d, text=text[d.start:d.end]) for d in detections]

        # Filter date types unless opted in
        if not detect_dates:
            detections = [d for d in detections if d.entity_type not in _DATE_TYPES]
        detections, exempted = _exempt(text, detections, allowed, domains, excluded, patterns)

        # Steps 7-13: [CLOUD EXTENSION] — no-ops in rules-only mode

        # Step 14: Sort detections by position
        detections.sort(key=lambda d: (d.start, -d.end))

        # Step 15: Apply replacements.
        token_mapper = (TokenMapper(text, detections, token_key, group_names=group_names)
                        if tokenize else None)
        redacted = _apply_replacements(
            text, detections, masking or self._label_for(referential_integrity, token_mapper)
        )

        # Report the inference so it can be audited. Spans in `evidence` are
        # offsets into the normalised text that was scanned; unlike
        # `detections`, they are not mapped back to the text as given.
        ranked = sorted(
            weights_to_ranking(country_scores).items(),
            key=lambda kv: (-kv[1], kv[0]),
        )
        result = RedactResult(
            redacted_text=redacted,
            detections=detections,
            source="rules",
            degraded=False,
            inferred_countries=tuple(ranked),
            evidence=tuple(evidence),
            detection_mode="declared" if countries else "inferred",
            tokens=token_mapper.tokens if token_mapper is not None else {},
            exempted=exempted,
        )

        # Step 17: Cache
        if cache:
            self._cache.put(cache_key, result)

        return result

    def _redact_cloud(
        self,
        text: str,
        *,
        countries: list[str] | None,
        country_hint: list[str] | None,
        context: "DocumentContext | None",
        chunk_offset: int,
        referential_integrity: bool,
        tokenize: bool,
        token_key: bytes | None = None,
        group_names: bool = True,
        allowed: dict[str, str],
        domains: dict[str, str],
        cache: bool,
        idempotency_key: str | None = None,
        chunking: object = "auto",
        excluded: frozenset[str] = frozenset(),
        patterns: tuple[tuple[str, re.Pattern[str]], ...] = (),
        masking: _Masking | None = None,
    ) -> RedactResult:
        """Run the rules here, then send what they left to the cloud tier.

        Local-first: the rules engine masks everything it can find on the
        caller's machine, and only that masked text is sent. The service looks
        for what has no shape to match on -- names, employers, diagnoses -- and
        answers with spans relative to the text it received, which are mapped
        back onto the original here.

        This is minimisation, not an exemption: what the rules miss, and the
        names and diagnoses the model is there to find, still travel.

        Options the service cannot honour raise rather than being ignored.
        Silently dropping one would mean returning a result that does not match
        what was asked for -- which, for anything that changes which spans come
        back, is under-redaction wearing a plausible face.
        """
        from euredact.cloud.chunking import resolve as resolve_chunking
        from euredact.cloud.chunking import run as run_chunked
        from euredact.cloud.client import MAX_COUNTRIES, CloudClient, TooLargeError

        # One country or several: the local pass runs all of them, and the
        # gateway's rules pass too. The model never sees a country, so a
        # document that spans two jurisdictions needs no single one
        # (rules-engine#209). None: the local pass runs every country's
        # patterns, as local mode does, and the request carries no country for
        # the service to infer them (rules-engine#279, euredact-inference#469).
        countries = countries or None
        if countries and len({c.strip().upper() for c in countries}) > MAX_COUNTRIES:
            raise ValueError(f"cloud mode takes at most {MAX_COUNTRIES} countries")
        if country_hint:
            raise ValueError("country_hint is not supported in cloud mode")
        if context is not None or chunk_offset:
            raise ValueError(
                "context/chunk_offset are not supported in cloud mode: pass the "
                "whole document, and cloud mode splits it itself when it is over "
                "the input cap (see chunking)")
        if referential_integrity:
            raise ValueError(
                "referential_integrity is not supported in cloud mode")
        split = resolve_chunking(chunking)

        with (nullcontext(self._cloud_client) if self._cloud_client is not None
              else CloudClient()) as client:
            # Dates are always on, whatever detect_dates says: that is the
            # rules output the model was trained against, and a date of birth
            # the rules can place has no reason to travel. It is the one
            # ignored option that is safe to ignore -- it can only cause MORE
            # to be detected, never less.
            #
            # No allowlist, no excluded types and no tokens on this pass. An
            # exemption says what the caller wants back, not what may leave:
            # an excluded EMAIL is still masked in the request. All three are
            # applied below, after the response, to the merged spans.
            local = self._redact_rules(
                text, countries=countries, country_hint=None, context=None,
                chunk_offset=0, referential_integrity=False, tokenize=False,
                allowed={}, domains={}, detect_dates=True, cache=cache,
            )
            masked, labels = _mask_for_cloud(text, local.detections)
            # The caller's countries; without any, the ones the local pass
            # inferred from the original text, strongest first: the masked
            # text leaves the service little to infer from. None inferred:
            # no country, and the service infers its own (rules-engine#279).
            codes = (list(dict.fromkeys(c.strip().upper() for c in countries)) if countries
                     else [code for code, _score in local.inferred_countries][:MAX_COUNTRIES])
            # `countries=` only for several, so a client written for one
            # country keeps working; neither without one.
            where: dict[str, object] = (
                {} if not codes else {"country": codes[0]} if len(codes) == 1
                else {"country": codes[0], "countries": codes})
            # Inferred countries are flagged so, to a client that takes the
            # flag: one written to the documented redact(text, country=...,
            # idempotency_key=...) does not (rules-engine#279).
            if codes and not countries and _takes_keyword(client.redact, "countries_inferred"):
                where["countries_inferred"] = True
            if split is None:
                remote = client.redact(masked, idempotency_key=idempotency_key, **where)
            else:
                # Over the input cap, the document is sent in parts and the
                # answers merged, all in the masked text (rules-engine#183).
                remote = run_chunked(
                    lambda part, key: client.redact(part, idempotency_key=key, **where),
                    masked, [(label[0], label[1]) for label in labels], split,
                    key=idempotency_key,
                    to_original=lambda s, e: _span_onto_original(s, e, masked, text, labels),
                    too_large=TooLargeError,
                    # Each part numbers its own people; they are numbered
                    # over the document only for the tokens (rules-engine#247).
                    group=(functools.partial(_number_people_over_parts,
                                             client=self._cloud_client)
                           if tokenize and group_names else None))

        # A new list throughout: `local` may be the cached rules result.
        remote_detections, cut = _cut_allowlisted(
            text, _onto_original(remote.detections, masked, text, labels), allowed)
        detections, exempted = _exempt(
            text, local.detections + remote_detections, allowed, domains, excluded, patterns)
        if cut:
            exempted = sorted(cut + exempted, key=lambda e: (e.start, -e.end))
        detections.sort(key=lambda d: (d.start, -d.end))
        if not (tokenize and group_names):
            # The person numbers serve the tokens only; nothing else reads
            # them, so they are not reported (rules-engine#233).
            detections = [d if d.entity is None else replace(d, entity=None)
                          for d in detections]
        token_mapper = (TokenMapper(text, detections, token_key, group_names=group_names)
                        if tokenize else None)
        # The service's name for each person the tokens label, with the
        # person's token, so a result restores on its own (rules-engine#248).
        people = []
        if token_mapper is not None and group_names:
            for person in remote.people:
                token = token_mapper.person_token(person.entity)
                if token is not None:
                    people.append(replace(person, token=token))
        return replace(
            local,
            redacted_text=_apply_replacements(
                text, detections, masking or self._label_for(False, token_mapper)),
            detections=detections,
            source="cloud",
            # Nothing inferred from the original text and so no country sent:
            # the service's inference is the only one there is (rules-engine#295).
            inferred_countries=(remote.inferred_countries if not codes and remote.inferred_countries
                                else local.inferred_countries),
            cloud=remote.cloud,
            review=_with_redacted_flags(_review_onto_original(
                remote.review, masked, text, labels,
                keep=lambda spans: _exempt(
                    text, _cut_allowlisted(text, spans, allowed)[0], allowed, domains,
                    excluded, patterns)[0]), detections),
            tokens=token_mapper.tokens if token_mapper is not None else {},
            exempted=exempted,
            people=people,
        )

    async def aredact(
        self,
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
        chunking: object = "auto",
    ) -> RedactResult:
        """Async version of redact().

        Offloads the CPU-bound rule engine work to a thread pool so it
        doesn't block the event loop. Safe to call concurrently from
        multiple async tasks.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            _DEFAULT_POOL,
            lambda: self.redact(
                text,
                countries=countries,
                country_hint=country_hint,
                context=context,
                chunk_offset=chunk_offset,
                mode=mode,
                referential_integrity=referential_integrity,
                tokenize=tokenize,
                token_key=token_key,
                group_names=group_names,
                allowlist=allowlist,
                allowlist_domains=allowlist_domains,
                allow_patterns=allow_patterns,
                exclude_types=exclude_types,
                mask_style=mask_style,
                mask_char=mask_char,
                replacement=replacement,
                detect_dates=detect_dates,
                cache=cache,
                idempotency_key=idempotency_key,
                chunking=chunking,
            ),
        )

    def redact_batch(
        self,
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
    ) -> list[RedactResult]:
        """Redact PII from multiple texts.

        Processes all texts sequentially using the same engine state.
        More efficient than calling ``redact()`` in a loop because
        country configs are loaded once.

        Returns results in the same order as the input texts.
        """
        # Pre-load countries once
        self._engine.load_countries(
            [c.upper() for c in countries] if countries else None
        )
        return [
            self.redact(
                text,
                countries=countries,
                country_hint=country_hint,
                mode=mode,
                referential_integrity=referential_integrity,
                tokenize=tokenize,
                token_key=token_key,
                group_names=group_names,
                allowlist=allowlist,
                allowlist_domains=allowlist_domains,
                allow_patterns=allow_patterns,
                exclude_types=exclude_types,
                mask_style=mask_style,
                mask_char=mask_char,
                replacement=replacement,
                detect_dates=detect_dates,
                cache=cache,
            )
            for text in texts
        ]

    async def aredact_batch(
        self,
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
        max_concurrency: int = 4,
    ) -> list[RedactResult]:
        """Async batch redaction with controlled concurrency.

        Processes texts concurrently using a thread pool. The
        ``max_concurrency`` parameter limits how many texts are
        processed in parallel (default 4).

        Returns results in the same order as the input texts.
        """
        # Pre-load countries once
        self._engine.load_countries(
            [c.upper() for c in countries] if countries else None
        )
        semaphore = asyncio.Semaphore(max_concurrency)

        async def _process(text: str) -> RedactResult:
            async with semaphore:
                return await self.aredact(
                    text,
                    countries=countries,
                    country_hint=country_hint,
                    mode=mode,
                    referential_integrity=referential_integrity,
                    tokenize=tokenize,
                    token_key=token_key,
                    group_names=group_names,
                    allowlist=allowlist,
                    allowlist_domains=allowlist_domains,
                    allow_patterns=allow_patterns,
                    exclude_types=exclude_types,
                    mask_style=mask_style,
                    mask_char=mask_char,
                    replacement=replacement,
                    detect_dates=detect_dates,
                    cache=cache,
                )

        return await asyncio.gather(*[_process(t) for t in texts])

    def redact_iter(
        self,
        texts: Iterator[str],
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
    ) -> Iterator[RedactResult]:
        """Lazy iterator that yields results one at a time.

        Useful for processing large datasets without loading all results
        into memory at once.
        """
        # Pre-load countries once
        self._engine.load_countries(
            [c.upper() for c in countries] if countries else None
        )
        for text in texts:
            yield self.redact(
                text,
                countries=countries,
                country_hint=country_hint,
                mode=mode,
                referential_integrity=referential_integrity,
                tokenize=tokenize,
                token_key=token_key,
                group_names=group_names,
                allowlist=allowlist,
                allowlist_domains=allowlist_domains,
                allow_patterns=allow_patterns,
                exclude_types=exclude_types,
                mask_style=mask_style,
                mask_char=mask_char,
                replacement=replacement,
                detect_dates=detect_dates,
                cache=cache,
            )
