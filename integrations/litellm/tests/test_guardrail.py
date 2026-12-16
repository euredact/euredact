"""EuredactGuardrail through LiteLLM's apply_guardrail hook, without a proxy.

Local rules only, so nothing leaves the test: they find the IBAN, the e-mail
address and the phone number. Person tokens, which need the cloud model, are
exercised through a mapping built by hand.
"""

import copy
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from euredact import EuRedact
from euredact.cloud.client import CloudError, QuotaExceededError, RateLimitedError
from euredact.types import RedactResult
from litellm.exceptions import BlockedPiiEntityError, GuardrailRaisedException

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


INSTRUCTION = "Write every placeholder exactly as it appears"


async def test_the_token_instruction_follows_the_system_prompt():
    g = guard()
    sent = {"texts": ["Je bent een helpdesk.", TICKET],
            "structured_messages": [{"role": "system", "content": "Je bent een helpdesk."},
                                    {"role": "user", "content": TICKET}]}
    system, user = (await g.apply_guardrail(sent, call(), "request"))["texts"]
    assert system.startswith("Je bent een helpdesk.\n\n") and INSTRUCTION in system
    assert INSTRUCTION not in user
    # It names a token of this request as its example.
    example = next(w.strip(".,") for w in system.split() if w.startswith(("BANK_ACCOUNT_", "EMAIL_")))
    assert example in user


async def test_without_a_system_prompt_it_ends_the_newest_user_message():
    g = guard()
    texts = [TICKET, "Dank u.", f"Nog een vraag over {IBAN}."]
    roles = [{"role": "user"}, {"role": "assistant"}, {"role": "user"}]
    sent = {"texts": texts, "structured_messages": roles}
    out = (await g.apply_guardrail(sent, call(), "request"))["texts"]
    assert [INSTRUCTION in t for t in out] == [False, False, True]
    assert out[2].startswith("Nog een vraag over BANK_ACCOUNT_")


@pytest.mark.parametrize("kw, text", [
    ({}, "Is de winkel open op zondag?"),                      # nothing tokenized
    ({"token_instruction": False}, TICKET),                    # turned off
    ({"pii_entities_config": {"ALL": "BLOCK"}}, "Is de winkel open op zondag?"),  # check mode
])
async def test_no_token_instruction(kw, text):
    out = (await request(guard(**kw), [text], call()))["texts"][0]
    assert INSTRUCTION not in out


async def test_the_token_instruction_can_be_worded_differently():
    out = (await request(guard(token_instruction="Houd {example} letterlijk."), [TICKET], call()))["texts"][0]
    assert out.split("\n\n")[-1].startswith(("Houd BANK_ACCOUNT_", "Houd EMAIL_"))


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


# The three shapes a streamed reply reaches the guardrail in. Each reply is cut
# into pieces of every size from 1 to 9 characters, so tokens split anywhere.
REPLY = "Beste PERSON_NAME_K7Q2a, we mailen EMAIL_B4XZ. Groet aan PERSON_NAME_K7Q2b."
RESTORED = f"Beste Bas Verhoeven, we mailen {EMAIL}. Groet aan Verhoeven."


def pieces(text, size):
    return [text[i:i + size] for i in range(0, len(text), size)]


async def stream_of(items):
    for item in items:
        yield item


async def collect(g, items, data):
    return [x async for x in g.async_post_call_streaming_iterator_hook(None, stream_of(items), data)]


def guard_with_people(call_id="call-1"):
    g = guard()
    g._mappings.add(call_id, PEOPLE)
    return g, call(call_id)


@pytest.mark.parametrize("size", range(1, 10))
async def test_a_streamed_chat_reply_is_restored_in_pieces(size):
    from litellm.types.utils import Delta, ModelResponseStream, StreamingChoices
    g, data = guard_with_people()
    chunks = [ModelResponseStream(choices=[StreamingChoices(index=0, delta=Delta(content=p))])
              for p in pieces(REPLY, size)]
    finish = StreamingChoices(index=0, delta=Delta(), finish_reason="stop")
    chunks.append(ModelResponseStream(choices=[finish]))
    out = await collect(g, chunks, data)
    assert len(out) == len(chunks), "no chunk is added or dropped"
    assert "".join(c.choices[0].delta.content or "" for c in out) == RESTORED
    # Released as it comes: the first piece already carries text.
    assert out[0].choices[0].delta.content or size < len("Beste ")


@pytest.mark.parametrize("size", range(1, 10))
async def test_a_streamed_responses_reply_is_restored_in_pieces(size):
    from litellm.types.llms.openai import OutputTextDeltaEvent, OutputTextDoneEvent, ResponsesAPIStreamEvents
    g, data = guard_with_people()
    events = [OutputTextDeltaEvent(type=ResponsesAPIStreamEvents.OUTPUT_TEXT_DELTA, item_id="m",
                                   output_index=0, content_index=0, delta=p) for p in pieces(REPLY, size)]
    events.append(OutputTextDoneEvent(type=ResponsesAPIStreamEvents.OUTPUT_TEXT_DONE, item_id="m",
                                      output_index=0, content_index=0, text=REPLY))
    out = await collect(g, events, data)
    assert "".join(e.delta for e in out[:-1]) == RESTORED
    assert out[-1].text == RESTORED


def sse(data, event):
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


@pytest.mark.parametrize("size", range(1, 10))
async def test_a_streamed_anthropic_reply_is_restored_in_pieces(size):
    g, data = guard_with_people()
    frames = [sse({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                  "content_block_start")]
    frames += [sse({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}},
                   "content_block_delta") for p in pieces(REPLY, size)]
    frames.append(sse({"type": "content_block_stop", "index": 0}, "content_block_stop"))
    # The bytes arrive cut at arbitrary places, not at frame boundaries.
    raw = b"".join(frames)
    out = await collect(g, [raw[i:i + 37] for i in range(0, len(raw), 37)], data)
    text = ""
    for frame in b"".join(out).decode().split("\n\n"):
        for line in frame.splitlines():
            if line.startswith("data: "):
                d = json.loads(line[6:])
                if d.get("type") == "content_block_delta":
                    text += d["delta"]["text"]
    assert text == RESTORED


async def test_streamed_tool_call_arguments_are_restored_as_valid_json():
    from litellm.types.utils import (
        ChatCompletionDeltaToolCall,
        Delta,
        Function,
        ModelResponseStream,
        StreamingChoices,
    )
    g = guard()
    g._mappings.add("call-1", {"PERSON_NAME_K7Q2a": 'Bas "de Bouwer" Verhoeven'})
    args = json.dumps({"name": "PERSON_NAME_K7Q2a"})
    chunks = [ModelResponseStream(choices=[StreamingChoices(index=0, delta=Delta(tool_calls=[
        ChatCompletionDeltaToolCall(index=0, function=Function(arguments=p))]))]) for p in pieces(args, 4)]
    finish = StreamingChoices(index=0, delta=Delta(), finish_reason="tool_calls")
    chunks.append(ModelResponseStream(choices=[finish]))
    out = await collect(g, chunks, call())
    joined = "".join(c.choices[0].delta.tool_calls[0].function.arguments
                     for c in out if c.choices[0].delta.tool_calls)
    assert json.loads(joined) == {"name": 'Bas "de Bouwer" Verhoeven'}


async def test_a_stream_without_a_mapping_passes_unchanged():
    g = guard()
    items = [b"event: ping\ndata: {}\n\n"]
    assert await collect(g, items, call("unknown")) == items


# -- When the euRedact service fails, and how many calls run at once ----------


class FakeCloud:
    """Stands in for the SDK's cloud client: raises *error*, or answers with
    nothing found after *delay* seconds, counting the calls in flight."""

    def __init__(self, error=None, delay=0.0):
        self.error, self.delay = error, delay
        self.in_flight = self.most = self.calls = 0
        self.lock = threading.Lock()

    def redact(self, text, **kw):
        with self.lock:
            self.calls += 1
            self.in_flight += 1
            self.most = max(self.most, self.in_flight)
        try:
            if self.error is not None:
                raise self.error
            time.sleep(self.delay)
            return RedactResult(redacted_text=text, detections=[], source="cloud")
        finally:
            with self.lock:
                self.in_flight -= 1


def cloud_guard(fake, **kw):
    g = guard(euredact_mode="cloud", api_key="erk_test_not_a_key", **kw)
    g._cloud = EuRedact(cloud_client=fake)
    g._concurrency = (time.monotonic(), 2)
    return g


FAILURES = [
    (CloudError("connection refused"), "could not be reached"),
    (CloudError("authentication failed", status=401), "API key was not accepted"),
    (CloudError("payment required", status=402), "budget does not cover"),
    (QuotaExceededError("quota", status=429), "daily quota is used up"),
    (RateLimitedError("slow down", status=429), "rate-limiting"),
    (CloudError("too large", status=413), "too long"),
    (CloudError("invalid", status=422), "check the guardrail's countries"),
    (CloudError("inference failed", status=502), "could not process"),
    (CloudError("no gpu", status=503), "no capacity"),
]


@pytest.mark.parametrize("error, says", FAILURES, ids=[s for _, s in FAILURES])
async def test_fail_closed_refuses_with_a_reason_and_without_the_text(error, says):
    g = cloud_guard(FakeCloud(error))
    with pytest.raises(GuardrailRaisedException) as raised:
        await request(g, [TICKET], call())
    message = str(raised.value)
    assert raised.value.status_code == 503 and says in message
    assert "not sent to the model" in message
    assert IBAN not in message and "erk_test" not in message


async def test_fail_open_lets_the_text_through_unmasked():
    g = cloud_guard(FakeCloud(CloudError("connection refused")), unreachable_fallback="fail_open")
    assert (await request(g, [TICKET], call()))["texts"] == [TICKET]


async def test_the_rules_fallback_masks_with_local_rules():
    g = cloud_guard(FakeCloud(CloudError("connection refused")), unreachable_fallback="rules")
    out = (await request(g, [TICKET], call()))["texts"][0]
    assert IBAN not in out and "BANK_ACCOUNT_" in out


async def test_texts_go_to_the_service_at_once_up_to_the_cap_and_keep_their_order():
    fake = FakeCloud(delay=0.1)
    g = cloud_guard(fake)
    g._concurrency = (time.monotonic(), 3)
    texts = [f"Bericht {i}" for i in range(8)]
    started = time.monotonic()
    out = (await request(g, texts, call()))["texts"]
    assert out == texts and fake.calls == 8
    assert fake.most == 3
    assert time.monotonic() - started < 0.8 * 0.1 * 8


class _Account(BaseHTTPRequestHandler):
    body = {}

    def do_GET(self):
        data = json.dumps(type(self).body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("body, cap", [
    ({"limits": {"max_concurrent": 4}}, 4),
    ({"usage": {}}, 2),                      # a gateway that does not say yet
])
async def test_the_cap_is_the_accounts_plan(body, cap):
    _Account.body = body
    server = HTTPServer(("127.0.0.1", 0), _Account)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        g = guard(euredact_mode="cloud", api_key="erk_test_not_a_key",
                  api_base=f"http://127.0.0.1:{server.server_port}")
        assert await g._parallel() == cap
    finally:
        server.shutdown()


def test_during_call_cannot_mask():
    with pytest.raises(ValueError, match="during_call cannot mask"):
        EuredactGuardrail(guardrail_name="e", event_hook=["during_call"])
    # A check that only refuses may run beside the model call.
    EuredactGuardrail(guardrail_name="e", event_hook="during_call", pii_entities_config={"ALL": "BLOCK"})
