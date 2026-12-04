"""A custom pattern's own validator, run inside the engine (rules-engine#216).

A package built on euredact used to run the engine, then filter the custom
matches with its own functions. By then a match it rejected had already won
its span over the built-in patterns and been masked into ``redacted_text``.
The conformance vectors ``custom-pattern-*`` cover the named validators in
both SDKs; this file covers what a vector cannot: callables, errors and the
failed-span rules.
"""

from __future__ import annotations

import warnings

import pytest

import euredact
from euredact import EuRedact


def _sdk(validator):
    sdk = EuRedact()
    sdk.add_custom_pattern("TICKET", r"\b06\d{8}\b", validator=validator)
    return sdk


def test_a_callable_filters_matches():
    sdk = EuRedact()
    sdk.add_custom_pattern("POLICY_NO", r"\bPOL-\d{9}\b", validator=lambda v: v.endswith("7"))
    out = sdk.redact("POL-123456787 and POL-123456780", cache=False).redacted_text
    assert out == "[POLICY_NO] and POL-123456780"


def test_a_rejected_match_leaves_its_span_to_the_built_in_patterns():
    text = "Bel 0612345678 morgen."
    assert _sdk(None).redact(text, countries=["NL"]).redacted_text == "Bel [TICKET] morgen."
    assert _sdk(lambda v: False).redact(text, countries=["NL"]).redacted_text == "Bel [PHONE] morgen."


def test_the_validator_sees_the_matched_text():
    seen = []
    _sdk(lambda v: seen.append(v) or True).redact("Bel 0612345678.", cache=False)
    assert seen == ["0612345678"]


def test_a_rejected_custom_match_casts_no_failed_span():
    # A failed built-in checksum drops any candidate strictly inside it, as a
    # fragment of a rejected identifier. A custom validator is a filter, not a
    # checksum: the phone number inside its rejected match is still a phone.
    sdk = EuRedact()
    sdk.add_custom_pattern("TELREF", r"T:06\d{8}\b", validator=lambda v: False)
    out = sdk.redact("Contact T:0612345678 today", countries=["NL"], cache=False)
    assert out.redacted_text == "Contact T:[PHONE] today"


def test_a_validator_that_raises_keeps_the_match_and_warns_once():
    def broken(_value):
        raise RuntimeError("lookup down")

    sdk = EuRedact()
    sdk.add_custom_pattern("BOOM", r"\bBOOM-\d+\b", validator=broken)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        out = sdk.redact("BOOM-1 BOOM-2", cache=False).redacted_text
        sdk.redact("BOOM-3", cache=False)
    assert out == "[BOOM] [BOOM]"
    assert len([w for w in caught if "BOOM" in str(w.message)]) == 1
    assert caught[0].category is RuntimeWarning


def test_an_unknown_validator_name_is_refused():
    with pytest.raises(ValueError, match="unknown validator 'lunh'"):
        EuRedact().add_custom_pattern("X", r"\bX\d+\b", validator="lunh")


def test_a_validator_of_another_type_is_refused():
    with pytest.raises(TypeError):
        EuRedact().add_custom_pattern("X", r"\bX\d+\b", validator=42)


def test_the_module_level_helper_takes_a_validator_and_a_context(monkeypatch):
    calls = []
    monkeypatch.setattr(euredact, "_get_instance", lambda: type(
        "S", (), {"add_custom_pattern": lambda self, *a: calls.append(a)})())
    euredact.add_custom_pattern("X", r"\bX\d+\b", validator="luhn")
    euredact.add_custom_pattern("Y", r"\bY\d+\b", context=["ref"])
    assert calls == [("X", r"\bX\d+\b", "luhn", None), ("Y", r"\bY\d+\b", None, ["ref"])]


# ── context: gate a custom pattern on a nearby label (rules-engine#219) ──


def _claims():
    sdk = EuRedact()
    sdk.add_custom_pattern("CLAIM_NO", r"\b\d{8}\b", context=["claim", "schadenummer"])
    return sdk


@pytest.mark.parametrize("text, expected", [
    ("Claim 20260417 is open.", "Claim [CLAIM_NO] is open."),
    ("Schadenummer: 20260417", "Schadenummer: [CLAIM_NO]"),            # case-insensitive
    ("claim_id,amount\n20260417,100", "claim_id,amount\n[CLAIM_NO],100"),  # column header
    ("Order 20260417 shipped.", "Order 20260417 shipped."),            # no label
])
def test_context_gates_a_custom_pattern(text, expected):
    assert _claims().redact(text, countries=["NL"], cache=False).redacted_text == expected


@pytest.mark.parametrize("bad, error", [
    ("claim", TypeError), ([""], TypeError), ([3], TypeError), ([], ValueError)])
def test_a_bad_context_is_refused(bad, error):
    with pytest.raises(error):
        EuRedact().add_custom_pattern("X", r"\bX\d\b", context=bad)
