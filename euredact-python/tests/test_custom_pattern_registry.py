"""Removing and listing custom patterns (rules-engine#223).

A service that reloads its configuration used to need a new EuRedact
instance, losing its cache and referential labels, to drop a pattern.
"""

from __future__ import annotations

import pytest

import euredact
from euredact import CustomPattern, EuRedact

TEXT = "CASE-20260401 en dossier DOS-123456"


def _sdk():
    sdk = EuRedact()
    sdk.add_custom_pattern("CASE_REF", r"CASE-\d{8}")
    sdk.add_custom_pattern("CASE_REF", r"DOS-\d{6}", context=["dossier"])
    sdk.add_custom_pattern("TICKET", r"T\d{12}", validator="luhn")
    return sdk


def test_custom_patterns_lists_what_was_registered_in_order():
    assert _sdk().custom_patterns() == [
        CustomPattern("CASE_REF", r"CASE-\d{8}"),
        CustomPattern("CASE_REF", r"DOS-\d{6}", context=("dossier",)),
        CustomPattern("TICKET", r"T\d{12}", validator="luhn"),
    ]


def test_remove_drops_every_pattern_of_that_name_and_the_cached_result():
    sdk = _sdk()
    assert sdk.redact(TEXT).redacted_text == "[CASE_REF] en dossier [CASE_REF]"
    assert sdk.remove_custom_pattern("CASE_REF") is True
    assert sdk.redact(TEXT).redacted_text == TEXT        # not the cached result
    assert [p.name for p in sdk.custom_patterns()] == ["TICKET"]


def test_removing_an_unknown_name_is_a_no_op():
    sdk = _sdk()
    assert sdk.remove_custom_pattern("NOPE") is False
    assert len(sdk.custom_patterns()) == 3


def test_a_removed_name_is_no_longer_a_type_name():
    sdk = _sdk()
    sdk.remove_custom_pattern("CASE_REF")
    with pytest.raises(ValueError, match="CASE_REF"):
        sdk.redact(TEXT, exclude_types=["CASE_REF"])


def test_a_name_can_be_registered_again_after_removal():
    sdk = _sdk()
    sdk.remove_custom_pattern("CASE_REF")
    sdk.add_custom_pattern("CASE_REF", r"DOS-\d{6}")
    assert sdk.redact(TEXT).redacted_text == "CASE-20260401 en dossier [CASE_REF]"


def test_the_module_level_helpers(monkeypatch):
    sdk = _sdk()
    monkeypatch.setattr(euredact, "_get_instance", lambda: sdk)
    assert len(euredact.custom_patterns()) == 3
    assert euredact.remove_custom_pattern("TICKET") is True
    assert [p.name for p in euredact.custom_patterns()] == ["CASE_REF", "CASE_REF"]
