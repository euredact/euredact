"""``include_types``: mask only the listed types (rules-engine#220).

Implemented as the complement of the list, fed to the ``exclude_types`` path,
so the exemptions, the cache key and cloud mode behave as they do there; these
tests pin what is specific to the include form.
"""

from __future__ import annotations

import pytest

from euredact import EuRedact

DOC = "Contact anna.kowalska@example.com or +32 470 12 34 56; IBAN BE71 0961 2345 6769."


def types(result):
    return [str(getattr(d.entity_type, "value", d.entity_type)) for d in result.detections]


def test_only_the_listed_types_are_reported_and_masked():
    r = EuRedact().redact(DOC, countries=["BE"], include_types=["email", "PHONE"])
    assert types(r) == ["EMAIL", "PHONE"]
    assert "BE71 0961 2345 6769" in r.redacted_text
    assert [(e.rule, e.rule_kind) for e in r.exempted] == [("BANK_ACCOUNT", "type")]


def test_exclude_types_applies_within_the_included_types():
    r = EuRedact().redact(DOC, countries=["BE"], include_types=["EMAIL", "PHONE"],
                          exclude_types=["PHONE"])
    assert types(r) == ["EMAIL"]


def test_the_instance_list_narrows_the_call_list():
    sdk = EuRedact(include_types=["EMAIL", "IBAN"])
    assert types(sdk.redact(DOC, countries=["BE"])) == ["EMAIL", "BANK_ACCOUNT"]
    assert types(sdk.redact(DOC, countries=["BE"], include_types=["BANK_ACCOUNT", "PHONE"])) == [
        "BANK_ACCOUNT"]


def test_a_custom_pattern_is_masked_only_when_listed():
    sdk = EuRedact()
    sdk.add_custom_pattern("CASE_REF", r"CASE-\d{8}")
    text = "Ref CASE-20260401, mail jan@example.be"
    assert sdk.redact(text, include_types=["EMAIL"]).redacted_text == "Ref CASE-20260401, mail [EMAIL]"
    assert sdk.redact(text, include_types=["CASE_REF"]).redacted_text == "Ref [CASE_REF], mail jan@example.be"


def test_the_cache_keeps_an_included_call_apart():
    sdk = EuRedact()
    assert "[BANK_ACCOUNT]" in sdk.redact(DOC, countries=["BE"]).redacted_text
    assert "[BANK_ACCOUNT]" not in sdk.redact(DOC, countries=["BE"], include_types=["EMAIL"]).redacted_text
    assert "[BANK_ACCOUNT]" in sdk.redact(DOC, countries=["BE"]).redacted_text


@pytest.mark.parametrize("bad", [[], ["EMAILS"]])
def test_an_empty_list_or_an_unknown_name_raises(bad):
    with pytest.raises(ValueError):
        EuRedact().redact(DOC, include_types=bad)
    with pytest.raises(ValueError):
        EuRedact(include_types=bad)


def test_lists_that_share_no_type_raise():
    with pytest.raises(ValueError, match="share no type"):
        EuRedact(include_types=["EMAIL"]).redact(DOC, include_types=["PHONE"])


def test_a_bare_string_is_refused():
    with pytest.raises(TypeError):
        EuRedact().redact(DOC, include_types="EMAIL")
