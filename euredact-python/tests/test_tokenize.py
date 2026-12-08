"""Reversible tokenization: redact(tokenize=True) and restore().

The use case is a prompt that goes to an LLM and comes back rewritten. The
tokens must survive that round trip verbatim, and restore() must put back
exactly what was taken out -- so most tests here assert on the round trip
rather than on the tokens themselves, which are random by design.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import euredact
from euredact.cloud import config as cloud_config
from euredact.cloud.client import CloudError, _to_result
from euredact.sdk import TOKEN_ALPHABET, TokenMapper, _apply_replacements, restore
from euredact.types import Detection, DetectionSource, EntityType

TOKEN = re.compile(rf"^[A-Z][A-Z0-9_]*_[{TOKEN_ALPHABET}]{{4}}$")
PROMPT = "Write an email to Joren (joren.janssens@euredact.be) about the invoice."


@pytest.fixture
def sdk():
    return euredact.EuRedact()


class TestTokens:
    def test_the_alphabet_keeps_its_documented_contract(self):
        # rules-engine#55: "no vowels, no 0/1/I/O" was documented while A, E, U
        # and Y were in the alphabet, and a real call produced POSTAL_CODE_KENE.
        assert not set(TOKEN_ALPHABET) & set("AEIOUY01")
        assert len(set(TOKEN_ALPHABET)) == len(TOKEN_ALPHABET)

    def test_the_prompt_use_case_round_trips(self, sdk):
        result = sdk.redact(PROMPT, countries=["BE"], tokenize=True)
        assert "joren.janssens@euredact.be" not in result.redacted_text
        assert result.tokens
        for token, value in result.tokens.items():
            assert TOKEN.match(token), token
            assert token in result.redacted_text
            assert value in PROMPT
        assert restore(result.redacted_text, result.tokens) == PROMPT

    def test_tokens_carry_the_entity_type(self, sdk):
        result = sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True)
        (token,) = result.tokens
        assert token.startswith("EMAIL_")
        assert result.tokens[token] == "jan@example.com"

    def test_same_value_same_token_within_a_call(self, sdk):
        text = "jan@example.com wrote to piet@example.com, cc jan@example.com"
        result = sdk.redact(text, countries=["NL"], tokenize=True)
        assert len(result.tokens) == 2
        assert len(result.detections) == 3
        assert restore(result.redacted_text, result.tokens) == text

    def test_a_new_call_gets_new_tokens(self, sdk):
        a = sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True, cache=False)
        b = sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True, cache=False)
        assert set(a.tokens) != set(b.tokens)

    def test_a_new_call_gets_new_tokens_with_the_default_cache(self, sdk):
        """The cache answered the second call with the first one's tokens,
        linking two prompts, and kept the mapping on the instance
        (rules-engine#177). The test above passed cache=False and missed it."""
        a = sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True)
        b = sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True)
        assert set(a.tokens) != set(b.tokens)
        assert len(sdk._cache._store) == 0
        assert restore(b.redacted_text, b.tokens) == "mail: jan@example.com"

    def test_tokens_are_per_call_not_per_instance(self, sdk):
        """Unlike referential labels, nothing is retained between calls."""
        sdk.redact("mail: jan@example.com", countries=["NL"], tokenize=True)
        plain = sdk.redact("mail: jan@example.com", countries=["NL"])
        assert plain.tokens == {}
        assert plain.redacted_text == "mail: [EMAIL]"

    def test_custom_pattern_name_is_the_type_prefix(self, sdk):
        sdk.add_custom_pattern("TICKET", r"\bTCK-\d{5}\b")
        result = sdk.redact("see TCK-12345", tokenize=True)
        (token,) = result.tokens
        assert token.startswith("TICKET_")
        assert restore(result.redacted_text, result.tokens) == "see TCK-12345"

    def test_tokenize_and_referential_integrity_are_exclusive(self, sdk):
        with pytest.raises(ValueError, match="tokenize and referential_integrity"):
            sdk.redact("x", tokenize=True, referential_integrity=True)
        # The guard runs before the cloud dispatch, so cloud mode says the same.
        with pytest.raises(ValueError, match="tokenize and referential_integrity"):
            sdk.redact("x", countries=["BE"], mode="cloud",
                       tokenize=True, referential_integrity=True)

    def test_a_document_that_already_holds_tokens_is_not_collided_with(self):
        """Redacting an LLM's reply to a tokenized prompt is the common case."""
        text = "Reply to EMAIL_BCDF and jan@example.com"
        mapper = TokenMapper(text, [Detection(
            entity_type=EntityType.EMAIL, start=24, end=39, text="jan@example.com",
            source=DetectionSource.RULES, country=None)])
        assert "EMAIL_BCDF" in mapper._taken
        seen = {mapper.get_token(d, "v%d" % i) for i, d in enumerate([Detection(
            entity_type=EntityType.EMAIL, start=0, end=1, text="", source=DetectionSource.RULES,
            country=None)] * 50)}
        assert "EMAIL_BCDF" not in seen and len(seen) == 50

    def test_batch_and_iter_carry_tokens(self, sdk):
        texts = ["mail: jan@example.com", "tel +31 6 12345678"]
        for result, text in zip(sdk.redact_batch(texts, countries=["NL"], tokenize=True), texts):
            assert restore(result.redacted_text, result.tokens) == text
        for result, text in zip(sdk.redact_iter(iter(texts), countries=["NL"], tokenize=True), texts):
            assert restore(result.redacted_text, result.tokens) == text

    @pytest.mark.asyncio
    async def test_async_entry_points_carry_tokens(self, sdk):
        text = "mail: jan@example.com"
        result = await sdk.aredact(text, countries=["NL"], tokenize=True)
        assert restore(result.redacted_text, result.tokens) == text
        (result,) = await sdk.aredact_batch([text], countries=["NL"], tokenize=True)
        assert restore(result.redacted_text, result.tokens) == text


class TestRestore:
    def test_empty_mapping_is_identity(self):
        assert restore("EMAIL_ABCD stays", {}) == "EMAIL_ABCD stays"

    def test_every_occurrence_is_restored(self):
        out = restore("EMAIL_ABCD, again EMAIL_ABCD.", {"EMAIL_ABCD": "a@b.c"})
        assert out == "a@b.c, again a@b.c."

    def test_a_token_glued_to_other_characters_is_still_restored(self):
        assert restore("EMAIL_ABCDs inbox", {"EMAIL_ABCD": "a@b.c"}) == "a@b.cs inbox"

    def test_longest_token_wins_when_one_prefixes_another(self):
        tokens = {"ID_ABCD": "short", "ID_ABCDEFGH_ABCD": "long"}
        assert restore("ID_ABCDEFGH_ABCD and ID_ABCD", tokens) == "long and short"

    def test_backslashes_and_group_references_in_values_are_literal(self):
        tokens = {"SECRET_ABCD": r"p\1$&\g<0>"}
        assert restore("key SECRET_ABCD", tokens) == r"key p\1$&\g<0>"


class TestCache:
    def test_a_plain_hit_is_not_served_to_a_tokenized_call(self, sdk):
        text = "mail: jan@example.com"
        assert sdk.redact(text, countries=["NL"]).redacted_text == "mail: [EMAIL]"
        result = sdk.redact(text, countries=["NL"], tokenize=True)
        assert result.tokens and "[EMAIL]" not in result.redacted_text

    def test_tokens_count_towards_the_cache_budget(self):
        from euredact.cache import _result_chars
        from euredact.types import RedactResult

        bare = RedactResult(redacted_text="x", detections=[])
        with_tokens = RedactResult(redacted_text="x", detections=[],
                                   tokens={"EMAIL_ABCD": "jan@example.com"})
        assert _result_chars(with_tokens) - _result_chars(bare) == len("EMAIL_ABCD") + len(
            "jan@example.com")


class TestApplyReplacements:
    """The helper is shared by the rules and cloud paths; only the cloud path
    can hand it spans that overlap, so that is tested on the helper itself."""

    @staticmethod
    def _det(start, end, text):
        return Detection(entity_type=EntityType.OTHER, start=start, end=end, text=text,
                         source=DetectionSource.CLOUD, country=None)

    def test_overlapping_spans_are_masked_as_one_region(self):
        text = "0123456789"
        dets = [self._det(0, 5, "01234"), self._det(3, 8, "34567")]
        out = _apply_replacements(text, dets, lambda d, s: f"<{s}>")
        assert out == "<01234567>89"

    def test_touching_spans_stay_two_regions(self):
        text = "0123456789"
        dets = [self._det(0, 3, "012"), self._det(3, 6, "345")]
        assert _apply_replacements(text, dets, lambda d, s: f"<{s}>") == "<012><345>6789"

    def test_a_span_inside_an_earlier_one_is_dropped(self):
        text = "0123456789"
        dets = [self._det(0, 8, "01234567"), self._det(3, 5, "34")]
        assert _apply_replacements(text, dets, lambda d, s: "#") == "#89"

    def test_tokens_over_overlapping_spans_still_round_trip(self):
        text = "0123456789"
        dets = [self._det(0, 5, "01234"), self._det(3, 8, "34567")]
        mapper = TokenMapper(text, dets)
        out = _apply_replacements(text, dets, mapper.get_token)
        assert restore(out, mapper.tokens) == text


CLOUD_DOC = "Patiënt Bas Verhoeven, mail bas@example.be"
CLOUD_PAYLOAD = {
    "job_id": "job-1",
    "status": "succeeded",
    "redacted_text": "Patiënt [PERSON_NAME], mail [EMAIL]",
    "entities": [
        # Relative to the text the service received, in which the address is
        # already `[EMAIL]`: the rules ran locally (rules-engine#28).
        {"start": 8, "end": 21, "text": "Bas Verhoeven", "type": "PERSON_NAME",
         "source": "model", "match": "exact_body"},
    ],
    "unlocated": [],
}


@pytest.fixture
def cloud(monkeypatch):
    """Route mode="cloud" through a scripted service response."""
    cloud_config.configure(api_key="erk_test", base_url="https://api.test")
    payloads = {}

    class FakeClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def redact(self, text, *, country, **kw):
            return _to_result(payloads.get("payload", CLOUD_PAYLOAD), text=text)

    monkeypatch.setattr("euredact.cloud.client.CloudClient", FakeClient)
    yield payloads
    cloud_config.reset()


class TestCloud:
    def test_without_tokenize_the_labels_are_bracketed(self, sdk, cloud):
        result = sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud")
        assert result.redacted_text == CLOUD_PAYLOAD["redacted_text"]
        assert result.tokens == {}

    def test_tokenize_rebuilds_from_the_service_spans(self, sdk, cloud):
        result = sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud", tokenize=True)
        assert result.source == "cloud"
        assert "Bas Verhoeven" not in result.redacted_text
        assert "bas@example.be" not in result.redacted_text
        assert len(result.tokens) == 2
        assert restore(result.redacted_text, result.tokens) == CLOUD_DOC

    def test_overlapping_service_spans_are_fully_masked(self, sdk, cloud):
        cloud["payload"] = dict(CLOUD_PAYLOAD, entities=[
            {"start": 8, "end": 21, "text": "Bas Verhoeven", "type": "PERSON_NAME",
             "source": "model"},
            {"start": 12, "end": 27, "text": "Verhoeven, mail", "type": "OTHER",
             "source": "model"},
        ])
        result = sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud", tokenize=True)
        assert "Verhoeven" not in result.redacted_text
        assert "mail" not in result.redacted_text
        assert restore(result.redacted_text, result.tokens) == CLOUD_DOC

    def test_spans_that_do_not_match_the_document_raise(self, sdk, cloud):
        cloud["payload"] = dict(CLOUD_PAYLOAD, entities=[
            {"start": 0, "end": 7, "text": "Someone", "type": "PERSON_NAME",
             "source": "model"},
        ])
        with pytest.raises(CloudError, match="span offsets"):
            sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud", tokenize=True)


KEY = "test-key-0123456789abcdef"
DOC = "Mail jan@example.be, then jan@example.be again. IBAN NL91 ABNA 0417 1643 00."
KEYED = re.compile(rf"^[A-Z][A-Z0-9_]*_[{TOKEN_ALPHABET}]{{12}}$")


class TestKeyedTokens:
    """tokenize=True with token_key: derived tokens, the same in every call
    and in both SDKs (rules-engine#210). The exact tokens are pinned by the
    keyed-token vectors in conformance/vectors.json, which TypeScript runs."""

    def test_the_derivation_is_pinned(self):
        # HMAC-SHA256 over "euredact-token-v1\\0EMAIL\\0jan@example.be", by
        # rejection sampling into TOKEN_ALPHABET. Changing this re-maps every
        # token a customer ever stored.
        from euredact.sdk import keyed_token_suffix
        assert keyed_token_suffix(b"0123456789abcdef", "EMAIL", "jan@example.be") == "6QF4K38MBC4S"

    def test_the_same_key_gives_the_same_tokens_in_every_call(self, sdk):
        a = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY)
        b = euredact.EuRedact().redact(DOC, countries=["NL"], tokenize=True, token_key=KEY.encode())
        assert a.redacted_text == b.redacted_text and a.tokens == b.tokens
        assert all(KEYED.match(t) for t in a.tokens)
        assert len(a.tokens) == 2  # the repeated address has one token

    def test_another_key_gives_other_tokens(self, sdk):
        a = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY)
        b = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY + "!")
        assert not set(a.tokens) & set(b.tokens)

    def test_the_round_trip_holds(self, sdk):
        r = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY)
        assert restore(r.redacted_text, r.tokens) == DOC

    def test_the_type_is_part_of_the_derivation(self):
        from euredact.sdk import keyed_token_suffix
        k = b"0123456789abcdef"
        assert keyed_token_suffix(k, "EMAIL", "x@y.be") != keyed_token_suffix(k, "PHONE", "x@y.be")

    def test_every_entry_point_applies_the_key(self, sdk):
        want = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY).redacted_text
        assert [r.redacted_text for r in sdk.redact_batch([DOC, DOC], countries=["NL"], tokenize=True,
                                                          token_key=KEY)] == [want, want]
        assert next(iter(sdk.redact_iter([DOC], countries=["NL"], tokenize=True,
                                         token_key=KEY))).redacted_text == want
        assert euredact.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY).redacted_text == want

    def test_cloud_mode_applies_the_key(self, sdk, cloud):
        a = sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud", tokenize=True, token_key=KEY)
        b = sdk.redact(CLOUD_DOC, countries=["BE"], mode="cloud", tokenize=True, token_key=KEY)
        assert a.redacted_text == b.redacted_text and len(a.tokens) == 2
        assert restore(a.redacted_text, a.tokens) == CLOUD_DOC

    @pytest.mark.parametrize(("kwargs", "error"), [
        ({"tokenize": True, "token_key": "too-short"}, ValueError),
        ({"tokenize": False, "token_key": KEY}, ValueError),
        ({"tokenize": True, "token_key": 12345678901234567}, TypeError),
        ({"tokenize": True, "token_key": KEY, "referential_integrity": True}, ValueError),
    ])
    def test_bad_keys_are_refused(self, sdk, kwargs, error):
        with pytest.raises(error):
            sdk.redact(DOC, countries=["NL"], **kwargs)

    def test_a_collision_raises_without_naming_either_value(self, monkeypatch):
        monkeypatch.setattr("euredact.sdk.keyed_token_suffix", lambda *a: "B" * 12)
        mapper = TokenMapper("", [], b"0123456789abcdef")
        det = Detection(entity_type=EntityType.EMAIL, start=0, end=1, text="a",
                        source=DetectionSource.RULES, country=None)
        mapper.get_token(det, "first@example.be")
        with pytest.raises(RuntimeError) as exc:
            mapper.get_token(det, "second@example.be")
        assert "example.be" not in str(exc.value)

    def test_the_key_is_not_kept_anywhere(self, sdk):
        r = sdk.redact(DOC, countries=["NL"], tokenize=True, token_key=KEY)
        assert KEY not in repr(r) and KEY not in repr(sdk.__dict__)

    def test_without_a_key_tokens_stay_random(self, sdk):
        a = sdk.redact(DOC, countries=["NL"], tokenize=True)
        b = sdk.redact(DOC, countries=["NL"], tokenize=True)
        assert all(TOKEN.match(t) for t in a.tokens) and set(a.tokens) != set(b.tokens)


# ── One person, one id (rules-engine#233) ───────────────────────────────────

from euredact.cloud.client import _to_result  # noqa: E402
from euredact.sdk import _form_letter, keyed_form_tag  # noqa: E402

PEOPLE = "Jānis Bērziņš rakstīja. Jāņa māte zvanīja Annai Ozolai. Jānis Bērziņš atbildēja."


def _people(entity_of=lambda value: {"Jānis Bērziņš": 1, "Jāņa": 1, "Annai Ozolai": 2}[value]):
    spans = []
    for value in ("Jānis Bērziņš", "Jāņa", "Annai Ozolai"):
        at = PEOPLE.find(value)
        while at >= 0:
            spans.append({"start": at, "end": at + len(value), "text": value,
                          "type": "PERSON_NAME", "source": "model", "entity": entity_of(value)})
            at = PEOPLE.find(value, at + 1)
    return _to_result({"entities": spans}, text=PEOPLE).detections


def test_a_persons_forms_share_an_id_with_a_letter_each():
    dets = _people()
    mapper = TokenMapper(PEOPLE, dets)
    out = _apply_replacements(PEOPLE, dets, mapper.get_token)
    tokens = re.findall(r"PERSON_NAME_[A-Z0-9]{4}[a-z]+", out)
    assert len(tokens) == 4
    jb, jana, anna, jb2 = tokens
    assert jb == jb2 and jb[:-1] == jana[:-1] and jb[-1] == "a" and jana[-1] == "b"
    assert anna[:-1] != jb[:-1] and anna[-1] == "a"
    assert restore(out, mapper.tokens) == PEOPLE


def test_a_reply_that_drops_the_letter_still_restores():
    dets = _people()
    mapper = TokenMapper(PEOPLE, dets)
    out = _apply_replacements(PEOPLE, dets, mapper.get_token)
    person = re.search(r"PERSON_NAME_[A-Z0-9]{4}", out).group(0)
    assert restore(f"Write to {person} today.", mapper.tokens) == "Write to Jānis Bērziņš today."


def test_without_entity_ids_every_value_gets_its_own_token():
    dets = _people(lambda value: None)
    assert all(d.entity is None for d in dets)
    out = _apply_replacements(PEOPLE, dets, TokenMapper(PEOPLE, dets).get_token)
    assert len(set(re.findall(r"PERSON_NAME_[A-Z0-9]{4}(?![a-z])", out))) == 3


def _keyed_call(text, forms):
    spans = []
    for value in forms:
        at = text.find(value)
        while at >= 0:
            spans.append({"start": at, "end": at + len(value), "text": value,
                          "type": "PERSON_NAME", "source": "model", "entity": 1})
            at = text.find(value, at + 1)
    dets = _to_result({"entities": spans}, text=text).detections
    mapper = TokenMapper(text, dets, KEY.encode())
    return _apply_replacements(text, dets, mapper.get_token), mapper.tokens


def test_keyed_forms_keep_their_token_across_calls():
    # The same person in two calls whose second forms differ: no token may
    # stand for two forms, so the two mappings merge into one.
    a_text, a = _keyed_call("Jānis Bērziņš rakstīja. Jāņa māte zvanīja.", ["Jānis Bērziņš", "Jāņa"])
    b_text, b = _keyed_call("Jānis Bērziņš atbildēja. Bērziņa kungs piekrita.",
                            ["Jānis Bērziņš", "Bērziņa kungs"])
    assert all(a[t] == b[t] for t in a.keys() & b.keys())
    assert {v: t for t, v in a.items() if t[-1].islower()}["Jānis Bērziņš"] == \
        {v: t for t, v in b.items() if t[-1].islower()}["Jānis Bērziņš"]
    merged = {**a, **b}
    assert restore(a_text + " " + b_text, merged) == (
        "Jānis Bērziņš rakstīja. Jāņa māte zvanīja. "
        "Jānis Bērziņš atbildēja. Bērziņa kungs piekrita.")


def test_keyed_form_tag_is_five_lower_case_letters():
    tag = keyed_form_tag(KEY.encode(), "PERSON_NAME", "Jāņa")
    assert re.fullmatch(r"[a-z]{5}", tag)
    assert tag == keyed_form_tag(KEY.encode(), "PERSON_NAME", "Jāņa")
    assert tag != keyed_form_tag(KEY.encode() + b"!", "PERSON_NAME", "Jāņa")


def test_group_names_off_gives_every_value_its_own_token():
    dets = _people()
    out = _apply_replacements(PEOPLE, dets, TokenMapper(PEOPLE, dets, group_names=False).get_token)
    tokens = re.findall(r"PERSON_NAME_[A-Z0-9]{4}(?![a-z])", out)
    assert len(tokens) == 4 and len(set(tokens)) == 3


def test_group_names_needs_tokenize():
    with pytest.raises(ValueError, match="group_names applies to tokenize=True only"):
        euredact.EuRedact().redact(PEOPLE, countries=["LV"], group_names=False)
    euredact.EuRedact().redact(PEOPLE, countries=["LV"], tokenize=True, group_names=False)


@pytest.mark.parametrize("bad", [True, "1", 1.5, None])
def test_an_entity_that_is_not_a_whole_number_is_ignored(bad):
    dets = _people(lambda value: bad)
    assert all(d.entity is None for d in dets)


def test_form_letters_run_a_to_z_then_aa():
    assert [_form_letter(i) for i in (0, 1, 25, 26, 27, 701, 702)] == \
        ["a", "b", "z", "aa", "ab", "zz", "aaa"]


def test_restore_reads_the_longest_form_first():
    tokens = {"PERSON_NAME_K7Q2": "Jan", "PERSON_NAME_K7Q2a": "Jan", "PERSON_NAME_K7Q2ab": "Jana"}
    assert restore("PERSON_NAME_K7Q2ab and PERSON_NAME_K7Q2a", tokens) == "Jana and Jan"


# ── One name per person in changed sentences (rules-engine#248) ─────────────

_RESTORE = json.loads((Path(__file__).resolve().parents[2]
                       / "conformance" / "restore_people.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _RESTORE, ids=lambda c: c["id"])
def test_restore_people_conformance(case):
    """``conformance/restore_people.json``, run by the TypeScript SDK too."""
    from euredact import Person, RedactResult

    result = RedactResult(redacted_text=case["redacted"], detections=[], tokens=case["tokens"],
                          people=[Person(**p) for p in case["people"]])
    source = result.tokens if case.get("as") == "tokens" else result
    assert restore(case["text"], source) == case["expect"]


def _people_payload(people):
    spans = []
    for value, entity in (("Jānis Bērziņš", 1), ("Jāņa", 1), ("Annai Ozolai", 2)):
        at = PEOPLE.find(value)
        while at >= 0:
            spans.append({"start": at, "end": at + len(value), "text": value,
                          "type": "PERSON_NAME", "source": "model", "entity": entity})
            at = PEOPLE.find(value, at + 1)
    return {"job_id": "job-1", "status": "succeeded", "redacted_text": PEOPLE,
            "entities": spans, "unlocated": [], **({"people": people} if people is not None else {})}


NAMED = [{"entity": 1, "name": "Jānis Bērziņš"}, {"entity": 2, "name": "Anna Ozola"}]


def test_a_tokenized_cloud_result_names_its_people_by_token(sdk, cloud):
    cloud["payload"] = _people_payload(NAMED)
    result = sdk.redact(PEOPLE, countries=["LV"], mode="cloud", tokenize=True)
    assert [(p.entity, p.name) for p in result.people] == [(1, "Jānis Bērziņš"), (2, "Anna Ozola")]
    for p in result.people:
        assert p.token in result.tokens and f"{p.token}a" in result.tokens
    jb = result.people[0].token
    # Unchanged, every form comes back exactly; in a new sentence, the name.
    assert restore(result.redacted_text, result) == PEOPLE
    anna = result.people[1].token
    reply = f"Paldies, {jb}b un {anna}a."
    assert restore(reply, result) == "Paldies, Jānis Bērziņš un Anna Ozola."
    assert restore(reply, result.tokens) == "Paldies, Jāņa un Annai Ozolai."


def test_without_people_from_the_service_the_fullest_form_is_used(sdk, cloud):
    cloud["payload"] = _people_payload(None)
    result = sdk.redact(PEOPLE, countries=["LV"], mode="cloud", tokenize=True)
    assert result.people == []
    jb = re.search(r"PERSON_NAME_[A-Z0-9]{4}", result.redacted_text).group(0)
    assert restore(f"Paldies, {jb}b.", result) == "Paldies, Jānis Bērziņš."


@pytest.mark.parametrize("kw", [{"tokenize": False}, {"tokenize": True, "group_names": False}])
def test_people_come_with_the_person_tokens_only(sdk, cloud, kw):
    cloud["payload"] = _people_payload(NAMED)
    assert sdk.redact(PEOPLE, countries=["LV"], mode="cloud", **kw).people == []


def test_a_people_entry_that_cannot_be_read_is_left_out():
    from euredact import Person

    result = _to_result({"entities": [], "people": [
        {"entity": "1", "name": "A"}, {"entity": 2, "name": " "}, "Jan", {"entity": True, "name": "B"},
        {"entity": 3, "name": "Ok Name"}]}, text="")
    assert result.people == [Person(entity=3, name="Ok Name")]
