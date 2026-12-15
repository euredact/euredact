"""What replaces a detected value: mask_style, mask_char, replacement (rules-engine#218).

The conformance vectors ``mask-style-*`` pin the styles in both SDKs; this file
covers the options' interplay, the cache and cloud mode.
"""

from __future__ import annotations

import pytest

from euredact import EuRedact, redact
from euredact.cloud import config as cloud_config
from euredact.cloud.client import _to_result

DOC = "IBAN BE68 5390 0754 7034, mail jan@example.be, postcode 1000 Brussel."


def test_partial_shows_the_last_four_of_a_long_identifier_only():
    """The e-mail address and the postcode are no identifiers: a fixed shape
    each, whatever their length (rules-engine#293)."""
    out = redact(DOC, countries=["BE"], mask_style="partial").redacted_text
    assert out == "IBAN **** **** **** 7034, mail *****@***.**, postcode ***** Brussel."


def test_partial_masks_a_custom_type_whole():
    """A custom type may be anything, so it is a fixed shape (rules-engine#293)."""
    sdk = EuRedact()
    sdk.add_custom_pattern("MEMBER_CODE", r"\bMBR-[A-Z]{4}-\d{6}\b")
    out = sdk.redact("Lid MBR-ABCD-123456.", mask_style="partial").redacted_text
    assert out == "Lid *****."


def test_a_replacement_function_gets_the_detection():
    out = redact(DOC, countries=["BE"],
                 replacement=lambda d: f"<{d.entity_type.value.lower()}>").redacted_text
    assert out == "IBAN <bank_account>, mail <email>, postcode <postal_code> Brussel."


def test_the_instance_default_and_a_per_call_override():
    sdk = EuRedact(mask_style="mask", mask_char="#")
    assert sdk.redact("Bel 0470 12 34 56.", countries=["BE"]).redacted_text == "Bel #### ## ## ##."
    assert sdk.redact("Bel 0470 12 34 56.", countries=["BE"], mask_style="label").redacted_text == "Bel [PHONE]."


def test_styles_key_the_cache():
    sdk = EuRedact()
    assert sdk.redact(DOC, countries=["BE"]).redacted_text.startswith("IBAN [BANK_ACCOUNT]")
    assert sdk.redact(DOC, countries=["BE"], mask_style="mask").redacted_text.startswith("IBAN ****")
    assert sdk.redact(DOC, countries=["BE"]).redacted_text.startswith("IBAN [BANK_ACCOUNT]")


def test_a_replacement_function_is_never_served_from_the_cache():
    calls = []
    sdk = EuRedact()
    for _ in range(2):
        sdk.redact("Bel 0470 12 34 56.", countries=["BE"],
                   replacement=lambda d: calls.append(d.text) or "X")
    assert calls == ["0470 12 34 56", "0470 12 34 56"]


@pytest.mark.parametrize("kw, error", [
    (dict(mask_style="stars"), ValueError),
    (dict(mask_style="mask", mask_char="##"), ValueError),
    (dict(mask_char="#"), ValueError),               # no style to apply it to
    (dict(mask_style="mask", tokenize=True), ValueError),
    (dict(mask_style="partial", referential_integrity=True), ValueError),
    (dict(replacement=3), TypeError),
    (dict(replacement=lambda d: 3), TypeError),     # must return text
])
def test_options_the_caller_cannot_have_meant_are_refused(kw, error):
    with pytest.raises(error):
        redact(DOC, countries=["BE"], cache=False, **kw)


CLOUD_DOC = "Anna Kowalska, mail anna@example.be"
CLOUD_PAYLOAD = {
    "job_id": "00000000-0000-0000-0000-000000000218",
    "status": "succeeded",
    "redacted_text": "[PERSON_NAME], mail [EMAIL]",
    "entities": [{"start": 0, "end": 13, "text": "Anna Kowalska", "type": "PERSON_NAME",
                  "source": "model", "match": "exact_body"}],
    "unlocated": [],
}


@pytest.fixture
def cloud(monkeypatch):
    cloud_config.configure(api_key="erk_test", base_url="https://api.test")
    sent: list[str] = []

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def redact(self, text, *, country, **kw):
            sent.append(text)
            return _to_result(CLOUD_PAYLOAD, text=text)

    monkeypatch.setattr("euredact.cloud.client.CloudClient", FakeClient)
    yield sent
    cloud_config.reset()


def test_cloud_mode_masks_the_result_but_sends_labels(cloud):
    r = EuRedact().redact(CLOUD_DOC, countries=["BE"], mode="cloud", mask_style="mask")
    assert cloud == ["Anna Kowalska, mail [EMAIL]"]
    # Neither the name's nor the address's length shows (rules-engine#293).
    assert r.redacted_text == "*****, mail *****@***.**"
