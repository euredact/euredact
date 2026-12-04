"""EuRedact -- European PII redaction SDK.

Quick start::

    import euredact

    result = euredact.redact("Jan Janssens, BSN 123456782, woont in Gent.")
    print(result.redacted_text)
    print(result.detections)

    # Batch processing:
    results = euredact.redact_batch(["text one", "text two"], countries=["NL"])

    # Async:
    result = await euredact.aredact("some text")

    # Available countries:
    print(euredact.available_countries())  # ['AT', 'BE', 'DE', 'NL', ...]
"""

from __future__ import annotations

import threading
from typing import Callable, Iterator

__version__ = "1.1.0"

from euredact.cloud.chunking import Chunking
from euredact.cloud.config import configure
from euredact.rules.bic_registry import set_bic_registry
from euredact.rules.context import DocumentContext
from euredact.sdk import EuRedact, restore
from euredact.types import (
    LEGACY_TYPE_ALIASES,
    ChunkInfo,
    CloudInfo,
    CountryEvidence,
    CustomPattern,
    Detection,
    DetectionSource,
    EntityType,
    Exemption,
    RedactResult,
    Review,
    Unlocated,
    Usage,
    UsageFactor,
    canonical_type,
)

__all__ = [
    "__version__",
    "add_custom_pattern",
    "remove_custom_pattern",
    "custom_patterns",
    "CustomPattern",
    "configure",
    "aredact",
    "aredact_batch",
    "available_countries",
    "DocumentContext",
    "clear",
    "set_bic_registry",
    "Detection",
    "DetectionSource",
    "EntityType",
    "Chunking",
    "ChunkInfo",
    "CountryEvidence",
    "LEGACY_TYPE_ALIASES",
    "canonical_type",
    "Exemption",
    "EuRedact",
    "redact",
    "redact_batch",
    "redact_iter",
    "RedactResult",
    "Review",
    "restore",
    "CloudInfo",
    "Unlocated",
    "Usage",
    "UsageFactor",
]

# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_instance: EuRedact | None = None
# Threads making their first call together each built an instance of their own,
# and with [fast] their concurrent re2 builds printed parse errors to stderr
# (rules-engine#157). One instance, built once.
_instance_lock = threading.Lock()


def _get_instance() -> EuRedact:
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                _instance = EuRedact()
    return _instance


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------


def add_custom_pattern(
    name: str, pattern: str, validator: str | Callable[[str], bool] | None = None,
    context: list[str] | None = None,
) -> None:
    """Register a custom regex pattern detected as *name*.

    *validator*, optional: a built-in validator's name or a function of the
    matched text that filters its matches; *context*, optional: words one of
    which must be near a match (see :meth:`EuRedact.add_custom_pattern`).
    """
    _get_instance().add_custom_pattern(name, pattern, validator, context)


def remove_custom_pattern(name: str) -> bool:
    """Remove every custom pattern registered as *name*; whether any was."""
    return _get_instance().remove_custom_pattern(name)


def custom_patterns() -> list[CustomPattern]:
    """The custom patterns registered with :func:`add_custom_pattern`."""
    return _get_instance().custom_patterns()


def clear() -> None:
    """Clear the result cache and referential integrity mappings.

    Call this in long-running processes to free PII from memory.
    """
    _get_instance().clear()


def available_countries() -> list[str]:
    """Return a sorted list of supported country codes (e.g. ``['AT', 'BE', ...]``)."""
    from euredact.rules.registry import CountryRegistry
    return CountryRegistry().available_countries


def redact(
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
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    include_types: list[str] | None = None,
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
        detect_dates: Include date-of-birth / date-of-death detections.
            Off by default -- bare dates are better handled by the cloud
            LLM tier. When True, the rule engine applies keyword and
            structural (JSON/CSV header) checks before emitting a date.
    """
    return _get_instance().redact(
        text,
        countries=countries,
        country_hint=country_hint,
        context=context,
        chunk_offset=chunk_offset,
        mode=mode,
        referential_integrity=referential_integrity,
        tokenize=tokenize,
        token_key=token_key,
        allowlist=allowlist,
        allowlist_domains=allowlist_domains,
        allow_patterns=allow_patterns,
        exclude_types=exclude_types,
        include_types=include_types,
        mask_style=mask_style,
        mask_char=mask_char,
        replacement=replacement,
        detect_dates=detect_dates,
        cache=cache,
        idempotency_key=idempotency_key,
        chunking=chunking,
    )


async def aredact(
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
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    include_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
    idempotency_key: str | None = None,
    chunking: object = "auto",
) -> RedactResult:
    """Async version of redact().

    Offloads CPU-bound work to a thread pool so it doesn't block the
    event loop. Safe to ``await`` from multiple concurrent tasks.
    """
    return await _get_instance().aredact(
        text,
        countries=countries,
        country_hint=country_hint,
        context=context,
        chunk_offset=chunk_offset,
        mode=mode,
        referential_integrity=referential_integrity,
        tokenize=tokenize,
        token_key=token_key,
        allowlist=allowlist,
        allowlist_domains=allowlist_domains,
        allow_patterns=allow_patterns,
        exclude_types=exclude_types,
        include_types=include_types,
        mask_style=mask_style,
        mask_char=mask_char,
        replacement=replacement,
        detect_dates=detect_dates,
        cache=cache,
        idempotency_key=idempotency_key,
        chunking=chunking,
    )


def redact_batch(
    texts: list[str],
    *,
    countries: list[str] | None = None,
    country_hint: list[str] | None = None,
    mode: str = "rules",
    referential_integrity: bool = False,
    tokenize: bool = False,
    token_key: str | bytes | None = None,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    include_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
) -> list[RedactResult]:
    """Redact PII from multiple texts at once.

    More efficient than calling ``redact()`` in a loop -- loads country
    configs once. Returns results in the same order as the input.
    """
    return _get_instance().redact_batch(
        texts,
        countries=countries,
        country_hint=country_hint,
        mode=mode,
        referential_integrity=referential_integrity,
        tokenize=tokenize,
        token_key=token_key,
        allowlist=allowlist,
        allowlist_domains=allowlist_domains,
        allow_patterns=allow_patterns,
        exclude_types=exclude_types,
        include_types=include_types,
        mask_style=mask_style,
        mask_char=mask_char,
        replacement=replacement,
        detect_dates=detect_dates,
        cache=cache,
    )


async def aredact_batch(
    texts: list[str],
    *,
    countries: list[str] | None = None,
    country_hint: list[str] | None = None,
    mode: str = "rules",
    referential_integrity: bool = False,
    tokenize: bool = False,
    token_key: str | bytes | None = None,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    include_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
    max_concurrency: int = 4,
) -> list[RedactResult]:
    """Async batch redaction with controlled concurrency.

    Processes texts concurrently in a thread pool. ``max_concurrency``
    limits parallel threads (default 4). Returns results in input order.
    """
    return await _get_instance().aredact_batch(
        texts,
        countries=countries,
        country_hint=country_hint,
        mode=mode,
        referential_integrity=referential_integrity,
        tokenize=tokenize,
        token_key=token_key,
        allowlist=allowlist,
        allowlist_domains=allowlist_domains,
        allow_patterns=allow_patterns,
        exclude_types=exclude_types,
        include_types=include_types,
        mask_style=mask_style,
        mask_char=mask_char,
        replacement=replacement,
        detect_dates=detect_dates,
        cache=cache,
        max_concurrency=max_concurrency,
    )


def redact_iter(
    texts: Iterator[str],
    *,
    countries: list[str] | None = None,
    country_hint: list[str] | None = None,
    mode: str = "rules",
    referential_integrity: bool = False,
    tokenize: bool = False,
    token_key: str | bytes | None = None,
    allowlist: list[str] | None = None,
    allowlist_domains: list[str] | None = None,
    allow_patterns: list[str] | None = None,
    exclude_types: list[str] | None = None,
    include_types: list[str] | None = None,
    mask_style: str | None = None,
    mask_char: str | None = None,
    replacement: Callable[[Detection], str] | None = None,
    detect_dates: bool = False,
    cache: bool = True,
) -> Iterator[RedactResult]:
    """Lazy iterator that yields results one at a time.

    Useful for processing large datasets without loading all results
    into memory. Loads country configs once on the first item.
    """
    return _get_instance().redact_iter(
        texts,
        countries=countries,
        country_hint=country_hint,
        mode=mode,
        referential_integrity=referential_integrity,
        tokenize=tokenize,
        token_key=token_key,
        allowlist=allowlist,
        allowlist_domains=allowlist_domains,
        allow_patterns=allow_patterns,
        exclude_types=exclude_types,
        include_types=include_types,
        mask_style=mask_style,
        mask_char=mask_char,
        replacement=replacement,
        detect_dates=detect_dates,
        cache=cache,
    )
