"""EuredactGuardrail through LiteLLM's apply_guardrail hook, without a proxy.

Local rules only, so nothing leaves the test: they find the IBAN, the e-mail
address and the phone number. Person tokens, which need the cloud model, are
exercised through a mapping built by hand.
"""

import copy
import json

import pytest
from litellm.exceptions import BlockedPiiEntityError

from litellm_euredact import EuredactGuardrail
from litellm_euredact.guardrail import _unfinished_tail

IBAN = "NL91 ABNA 0417 1643 00"
EMAIL = "bas@example.nl"
TICKET = f"Klant Bas Verhoeven, IBAN {IBAN}, mail {EMAIL}."
KEY = "a-token-key-for-the-tests-0123"


def guard(**kw):
    return EuredactGuardrail(guardrail_name="euredact", event_hook=["pre_call", "post_call"],
                             countries=["NL"], **kw)


def call(call_id="call-1", **extra):
    return {"litellm_call_id": call_id, "metadata": {"user_api_key_alias": "test"}, **extra}


async def request(g, texts, data):
    return await g.apply_guardrail({"texts": list(texts)}, data, "request")


async def response(g, texts, data):
    return await g.apply_guardrail({"texts": list(texts)}, data, "response")


async def test_the_request_is_redacted_and_the_reply_restored():
    g, data = guard(), call()
    out = (await request(g, [TICKET], data))["texts"][0]
    assert IBAN not in out and EMAIL not in out
    assert "BANK_ACCOUNT_" in out and "EMAIL_" in out
    iban_token = next(w.strip(",") for w in out.split() if w.startswith("BANK_ACCOUNT_"))
    reply = f"De terugbetaling naar {iban_token} is verwerkt."
    restored = (await response(g, [reply], data))["texts"][0]
    assert restored == f"De terugbetaling naar {IBAN} is verwerkt."


async def test_the_mapping_never_enters_the_request_data():
    """LiteLLM hands request metadata to its logging integrations, which is
    where Presidio keeps its mapping."""
    g, data = guard(), call()
    before = copy.deepcopy(data)
    await request(g, [TICKET], data)
    assert data == before
    assert IBAN not in json.dumps(data) and EMAIL not in json.dumps(data)


async def test_one_value_gets_one_token_in_every_message_of_a_call():
    g, data = guard(), call()
    first, second = (await request(g, [TICKET, f"Nogmaals: {IBAN}"], data))["texts"]
    token = next(w.strip(",.") for w in first.split() if w.startswith("BANK_ACCOUNT_"))
    assert token in second


async def test_a_token_key_keeps_tokens_across_calls():
    g = guard(token_key=KEY)
    a = (await request(g, [TICKET], call("a")))["texts"][0]
    b = (await request(g, [TICKET], call("b")))["texts"][0]
    assert a == b
    # Without one, each call has its own.
    g = guard()
    a = (await request(g, [TICKET], call("a")))["texts"][0]
    assert a != (await request(g, [TICKET], call("b")))["texts"][0]


async def test_a_reply_from_another_call_is_not_restored():
    g = guard()
    out = (await request(g, [TICKET], call("a")))["texts"][0]
    assert (await response(g, [out], call("b")))["texts"][0] == out


async def test_output_parse_pii_off_leaves_the_reply_alone():
    g, data = guard(output_parse_pii=False), call()
    out = (await request(g, [TICKET], data))["texts"][0]
    assert (await response(g, [out], data))["texts"][0] == out


async def test_a_blocked_type_refuses_the_request_and_names_only_its_type():
    g = guard(pii_entities_config={"BANK_ACCOUNT": "BLOCK"})
    with pytest.raises(BlockedPiiEntityError) as raised:
        await request(g, [TICKET], call())
    assert "BANK_ACCOUNT" in str(raised.value) and IBAN not in str(raised.value)
    # Text without one is redacted as usual.
    out = (await request(g, [f"mail {EMAIL}"], call()))["texts"][0]
    assert EMAIL not in out


async def test_check_mode_blocks_on_any_type_and_never_rewrites():
    g = guard(pii_entities_config={"ALL": "BLOCK"})
    with pytest.raises(BlockedPiiEntityError):
        await request(g, [f"mail {EMAIL}"], call())
    clean = "Is de winkel open op zondag?"
    assert (await request(g, [clean], call()))["texts"] == [clean]


async def test_excluded_types_and_the_allowlist_stay():
    g = guard(exclude_types=["EMAIL"], allowlist=[IBAN])
    out = (await request(g, [TICKET], call()))["texts"][0]
    assert EMAIL in out and IBAN in out


async def test_countries_per_request():
    """`guardrails: [{"euredact": {"extra_body": {"countries": [...]}}}]` in
    the request overrides the configured countries."""
    g = guard()
    belgian = "Rijksregisternummer 85.07.30-033.28"
    data = call(metadata={"guardrails": [{"euredact": {"extra_body": {"countries": ["BE"]}}}]})
    out = (await request(g, [belgian], data))["texts"][0]
    assert "85.07.30-033.28" not in out


@pytest.mark.parametrize("bad, message", [
    ({"pii_entities_config": {"BANK_ACCOUNT": "DROP"}}, "MASK or BLOCK"),
    ({"pii_entities_config": {"IBAN_NUMBER": "MASK"}}, "unknown euRedact type"),
    ({"token_key": "short"}, "at least 16"),
    ({"euredact_mode": "cloud"}, "EUREDACT_API_KEY"),
    ({"euredact_mode": "local"}, "'rules' or 'cloud'"),
])
def test_settings_are_checked_at_startup(bad, message, monkeypatch):
    monkeypatch.delenv("EUREDACT_API_KEY", raising=False)
    with pytest.raises(ValueError, match=message):
        guard(**bad)


def test_cloud_settings_read_the_environment(monkeypatch):
    monkeypatch.setenv("EU_KEY", "erk_test_key")
    g = guard(euredact_mode="cloud", api_key="os.environ/EU_KEY", api_base="gw.example.com")
    config = g._cloud._cloud_client.config
    assert (config.api_key, config.base_url) == ("erk_test_key", "https://gw.example.com")
    assert config.headers["X-Euredact-Client"].startswith("litellm/")


def tool_call(arguments):
    return {"id": "call_1", "type": "function", "function": {"name": "refund", "arguments": arguments}}


async def test_tool_calls_are_redacted_and_restored_as_json():
    """Earlier tool calls in the conversation are redacted like the messages;
    a tool call the model makes gets the original values back, as valid JSON,
    since the client runs it."""
    g, data = guard(), call()
    sent = {"texts": [TICKET], "tool_calls": [tool_call(json.dumps({"iban": IBAN, "note": f"mail {EMAIL}"}))]}
    out = await g.apply_guardrail(sent, data, "request")
    args = json.loads(out["tool_calls"][0]["function"]["arguments"])
    assert args["iban"].startswith("BANK_ACCOUNT_") and EMAIL not in args["note"]
    made = {"texts": [], "tool_calls": [tool_call(json.dumps({"to": args["iban"]}))]}
    back = await g.apply_guardrail(made, data, "response")
    assert json.loads(back["tool_calls"][0]["function"]["arguments"]) == {"to": IBAN}


async def test_a_blocked_type_in_tool_call_arguments_refuses_the_request():
    g = guard(pii_entities_config={"BANK_ACCOUNT": "BLOCK"})
    sent = {"texts": ["Doe de terugbetaling."], "tool_calls": [tool_call(json.dumps({"iban": IBAN}))]}
    with pytest.raises(BlockedPiiEntityError):
        await g.apply_guardrail(sent, call(), "request")


async def test_arguments_that_are_not_json_are_handled_as_text():
    g, data = guard(), call()
    out = await g.apply_guardrail({"tool_calls": [tool_call(f"iban={IBAN}")]}, data, "request")
    masked = out["tool_calls"][0]["function"]["arguments"]
    assert IBAN not in masked
    back = await g.apply_guardrail({"tool_calls": [tool_call(masked)]}, data, "response")
    assert back["tool_calls"][0]["function"]["arguments"] == f"iban={IBAN}"


# -- Streaming: what a reply arriving in pieces may release -------------------

PEOPLE = {"PERSON_NAME_K7Q2": "Verhoeven", "PERSON_NAME_K7Q2a": "Bas Verhoeven",
          "PERSON_NAME_K7Q2b": "Verhoeven", "EMAIL_B4XZ": EMAIL}


@pytest.mark.parametrize("text, held", [
    ("Beste PERSON_NA", len("PERSON_NA")),
    ("Beste PERSON_NAME_K7Q2", len("PERSON_NAME_K7Q2")),   # a letter may follow
    ("Beste PERSON_NAME_K7Q2a", len("PERSON_NAME_K7Q2a")),
    ("Mail EMAIL_B4XZ", 0),                                 # complete, nothing extends it
    ("Mail email_b4", len("email_b4")),                     # in any case
    ("Beste klant,", 0),
])
def test_the_unfinished_tail(text, held):
    assert _unfinished_tail(text, PEOPLE) == held


async def test_a_streamed_reply_only_ever_grows_and_ends_restored():
    """LiteLLM's incremental stream emits each round's text minus the
    holdback, and refuses a round that would take back what it sent."""
    g, data = guard(), call()
    g._mappings.add("call-1", PEOPLE)
    reply = "Beste PERSON_NAME_K7Q2a, we mailen EMAIL_B4XZ. Groet aan PERSON_NAME_K7Q2b."
    sent = ""
    for end in range(1, len(reply) + 1):
        out = await response(g, [reply[:end]], data)
        text, hold = out["texts"][0], out["stream_holdback_chars"][0]
        release = text[: len(text) - (0 if end == len(reply) else hold)]
        assert release.startswith(sent), (reply[:end], sent, release)
        sent = max(sent, release, key=len)
    assert sent == f"Beste Bas Verhoeven, we mailen {EMAIL}. Groet aan Verhoeven."
