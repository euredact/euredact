"""Shared conformance suite — the same vectors run against the TypeScript SDK.

``conformance/vectors.json`` at the repository root is language-neutral: input
plus expected detections, no Python or JavaScript detail. Both SDKs run it, so
a behavioural difference between them fails a test instead of going unnoticed
until someone diffs two corpora.

The TypeScript side is ``euredact-ts/src/__tests__/conformance.ts``. When you
add a case here, both suites pick it up automatically.
"""

import json
from pathlib import Path

import pytest

from euredact.sdk import EuRedact
from euredact.types import EntityType

VECTORS_PATH = Path(__file__).resolve().parents[2] / "conformance" / "vectors.json"


def _load() -> list[dict]:
    if not VECTORS_PATH.exists():  # pragma: no cover - repository layout guard
        pytest.skip(f"conformance vectors not found at {VECTORS_PATH}")
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["cases"]


CASES = _load()


@pytest.fixture(scope="module")
def conformance_sdk():
    return EuRedact()


# Vector options are spelled as in the TypeScript RedactOptions; this maps
# them onto the Python keyword names.
_OPTION_NAMES = {"allowlist": "allowlist", "allowlistDomains": "allowlist_domains",
                 "excludeTypes": "exclude_types",
                 "allowPatterns": "allow_patterns", "maskStyle": "mask_style",
                 "maskChar": "mask_char", "tokenize": "tokenize", "tokenKey": "token_key",
                 "groupNames": "group_names"}


def _fake_cloud(monkeypatch, payload):
    """Answer every cloud request with *payload*, through the real parser."""
    from euredact.cloud import config as cloud_config
    from euredact.cloud.client import _to_result

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def redact(self, text, **kw):
            return _to_result(payload, text=text)

    cloud_config.configure(api_key="erk_conformance", base_url="https://api.test")
    monkeypatch.setattr("euredact.cloud.client.CloudClient", FakeClient)


def _redact(sdk, case, monkeypatch=None):
    options = {_OPTION_NAMES[k]: v for k, v in (case.get("options") or {}).items()}
    if case.get("cloudResponse") is not None:
        # The service's answer is given by the case: mode="cloud" through a fake.
        _fake_cloud(monkeypatch, case["cloudResponse"])
        return EuRedact().redact(case["text"], countries=case.get("countries"),
                                 mode="cloud", cache=False, **options)
    if case.get("customPatterns"):
        # Registrations are per instance, so a case that makes some gets its own.
        sdk = EuRedact()
        for p in case["customPatterns"]:
            sdk.add_custom_pattern(p["name"], p["pattern"], validator=p.get("validator"),
                                   context=p.get("context"))
    return sdk.redact(
        case["text"],
        countries=case.get("countries"),
        detect_dates=True,
        cache=False,
        **options,
    )


def _detections_by_type(result) -> dict[str, list[str]]:
    by_type: dict[str, list[str]] = {}
    for d in result.detections:
        etype = d.entity_type.value if isinstance(d.entity_type, EntityType) else d.entity_type
        by_type.setdefault(etype, []).append(d.text)
    return by_type


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_conformance_vector(conformance_sdk, case, monkeypatch):
    result = _redact(conformance_sdk, case, monkeypatch)
    got = _detections_by_type(result)

    if "expectRedactedText" in case:
        assert result.redacted_text == case["expectRedactedText"], (
            f"{case['id']}: redacted text {result.redacted_text!r}"
        )

    for etype in case.get("mustNotDetect", []):
        assert got.get(etype, []) == [], (
            f"{case['id']}: expected no {etype}, got {got.get(etype)}"
        )

    for etype, expected in (case.get("mustDetect") or {}).items():
        assert got.get(etype, []) == expected, (
            f"{case['id']}: {etype} expected {expected}, got {got.get(etype, [])}"
        )

    rules = {d.text: d.rule for d in result.detections}
    for value, rule in (case.get("expectRules") or {}).items():
        assert rules.get(value) == rule, (
            f"{case['id']}: rule of {value!r} expected {rule!r}, got {rules.get(value)!r}"
        )


def test_vector_ids_are_unique():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))


def test_every_case_asserts_something():
    """A case with neither expectation would pass silently and prove nothing."""
    for c in CASES:
        assert (
            c.get("mustDetect") or c.get("mustNotDetect") or "expectRedactedText" in c
        ), f"{c['id']} asserts nothing"
