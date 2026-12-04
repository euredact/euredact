"""``allow_patterns``: keep a detection whose whole text matches (rules-engine#221).

The allowlist keeps exact values; a switchboard range or a test-data range
cannot be listed value by value.
"""

from __future__ import annotations

import pytest

from euredact import EuRedact

DOC = "Bel +32 2 555 1234 (centrale) of +32 470 12 34 56, mail jan@example.be."
SWITCHBOARD = r"\+32 2 555 \d{4}"


def test_a_matching_detection_is_kept_and_reported():
    r = EuRedact().redact(DOC, countries=["BE"], allow_patterns=[SWITCHBOARD])
    assert r.redacted_text == "Bel +32 2 555 1234 (centrale) of [PHONE], mail [EMAIL]."
    assert [(e.text, e.rule, e.rule_kind) for e in r.exempted] == [
        ("+32 2 555 1234", SWITCHBOARD, "pattern")]


def test_the_pattern_must_match_the_whole_detection():
    r = EuRedact().redact(DOC, countries=["BE"], allow_patterns=[r"\+32 2 555"])
    assert "[PHONE] (centrale)" in r.redacted_text


def test_instance_and_call_patterns_are_merged():
    sdk = EuRedact(allow_patterns=[r".*@example\.be"])
    r = sdk.redact(DOC, countries=["BE"], allow_patterns=[SWITCHBOARD])
    assert r.redacted_text == "Bel +32 2 555 1234 (centrale) of [PHONE], mail jan@example.be."


def test_the_cache_keeps_a_call_with_patterns_apart():
    sdk = EuRedact()
    assert "[PHONE] (centrale)" in sdk.redact(DOC, countries=["BE"]).redacted_text
    assert "1234 (centrale)" in sdk.redact(DOC, countries=["BE"], allow_patterns=[SWITCHBOARD]).redacted_text
    assert "[PHONE] (centrale)" in sdk.redact(DOC, countries=["BE"]).redacted_text


@pytest.mark.parametrize("bad, error", [
    (["(a+)+b"], ValueError),   # catastrophic backtracking
    (["("], ValueError),        # not a regex
    ("x", TypeError),           # a bare string
    ([3], TypeError),
])
def test_bad_patterns_are_refused(bad, error):
    with pytest.raises(error):
        EuRedact().redact(DOC, allow_patterns=bad)
    with pytest.raises(error):
        EuRedact(allow_patterns=bad)
