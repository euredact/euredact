"""The guardrail in a real LiteLLM proxy (`litellm --config`), with a mock model.

The mock model answers with a fixed reply. With a token key the IBAN's token is
known before the proxy starts, so the reply can carry it, and the test sees
whether the client gets the IBAN back. A logging callback records what LiteLLM
hands its logging integrations.

Run with `pytest -m e2e`; it needs the `litellm[proxy]` extra.
"""

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from euredact import EuRedact

pytestmark = pytest.mark.e2e

IBAN = "NL91 ABNA 0417 1643 00"
TICKET = f"Klant vraagt een terugbetaling op IBAN {IBAN}, graag snel."
KEY = "e2e-token-key-0123456789abcdef"

LOGGER = '''
import json, os
from litellm.integrations.custom_logger import CustomLogger
class Recorder(CustomLogger):
    def log_pre_api_call(self, model, messages, kwargs):
        with open(os.environ["E2E_LOG"] + ".sent", "a") as f:
            f.write(json.dumps(messages, default=str) + "\\n")

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        slo = kwargs.get("standard_logging_object") or {}
        with open(os.environ["E2E_LOG"], "a") as f:
            f.write(json.dumps({"messages": kwargs.get("messages"), "input": kwargs.get("input"),
                                "metadata": (kwargs.get("litellm_params") or {}).get("metadata"),
                                "response": str(response_obj),
                                "slo_messages": slo.get("messages"), "slo_response": slo.get("response")},
                               default=str) + "\\n")
recorder = Recorder()
'''


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    if shutil.which("litellm", path=os.path.dirname(sys.executable)) is None:
        pytest.skip("litellm[proxy] is not installed")
    work = tmp_path_factory.mktemp("proxy")
    token = EuRedact().redact(TICKET, countries=["NL"], tokenize=True, token_key=KEY, cache=False)
    iban_token = next(t for t in token.tokens if t.startswith("BANK_ACCOUNT_"))
    reply = f"De terugbetaling naar {iban_token} is verwerkt."
    (work / "recorder.py").write_text(LOGGER)
    (work / "config.yaml").write_text(textwrap.dedent(f"""
        model_list:
          - model_name: mock
            litellm_params:
              model: openai/gpt-4o-mini
              api_key: sk-mock
              mock_response: {json.dumps(reply)}
          - model_name: mock-tool
            litellm_params:
              model: openai/gpt-4o-mini
              api_key: sk-mock
              mock_response: ""
              mock_tool_calls:
                - id: call_1
                  type: function
                  function:
                    name: refund
                    arguments: {json.dumps(json.dumps({"iban": iban_token}))}
        litellm_settings:
          callbacks: recorder.recorder
        guardrails:
          - guardrail_name: euredact
            litellm_params:
              guardrail: litellm_euredact.EuredactGuardrail
              mode: [pre_call, post_call, logging_only]
              default_on: true
              countries: ["NL"]
              token_key: {KEY}
          - guardrail_name: euredact-check
            litellm_params:
              guardrail: litellm_euredact.EuredactGuardrail
              mode: pre_call
              # Sees the request as the client sent it, before the
              # guardrail above has replaced the IBAN with a token.
              scan_raw_request: true
              pii_entities_config:
                BANK_ACCOUNT: BLOCK
    """))
    port, master = _free_port(), f"sk-e2e-{secrets.token_hex(16)}"
    log = work / "logged.jsonl"
    env = {**os.environ, "LITELLM_MASTER_KEY": master, "E2E_LOG": str(log)}
    proc = subprocess.Popen(
        [os.path.join(os.path.dirname(sys.executable), "litellm"), "--config", "config.yaml",
         "--port", str(port)], cwd=work, env=env,
        stdout=open(work / "proxy.log", "w"), stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    for _ in range(90):
        try:
            urllib.request.urlopen(base + "/health/liveliness", timeout=2)
            break
        except OSError:
            if proc.poll() is not None:
                pytest.fail((work / "proxy.log").read_text()[-3000:])
            time.sleep(1)
    yield {"base": base, "master": master, "log": log, "reply": reply, "work": work}
    proc.terminate()
    proc.wait(timeout=20)


def post(p, path, body):
    req = urllib.request.Request(p["base"] + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {p['master']}",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


RESTORED = f"De terugbetaling naar {IBAN} is verwerkt."


def test_chat_completions(proxy):
    status, body = post(proxy, "/v1/chat/completions", {
        "model": "mock", "messages": [{"role": "system", "content": "Je bent een helpdesk."},
                                      {"role": "user", "content": TICKET}]})
    assert status == 200, body
    assert json.loads(body)["choices"][0]["message"]["content"] == RESTORED
    # The model was sent the tokens, with the instruction to keep them, after
    # the system prompt.
    sent = json.loads(Path(str(proxy["log"]) + ".sent").read_text().splitlines()[-1])
    assert IBAN not in json.dumps(sent)
    assert "Write every placeholder exactly as it appears" in sent[0]["content"]


def test_chat_completions_streamed(proxy):
    status, body = post(proxy, "/v1/chat/completions", {
        "model": "mock", "stream": True, "messages": [{"role": "user", "content": TICKET}]})
    assert status == 200, body
    pieces = []
    for line in body.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            for choice in json.loads(line[6:]).get("choices", []):
                pieces.append((choice.get("delta") or {}).get("content") or "")
    assert "".join(pieces) == RESTORED
    assert len([p for p in pieces if p]) > 1, "the reply should still arrive in pieces"


def test_responses(proxy):
    status, body = post(proxy, "/v1/responses", {"model": "mock", "input": TICKET})
    assert status == 200, body
    assert RESTORED in body and "BANK_ACCOUNT_" not in body


def test_anthropic_messages(proxy):
    status, body = post(proxy, "/v1/messages", {
        "model": "mock", "max_tokens": 100, "messages": [{"role": "user", "content": TICKET}]})
    assert status == 200, body
    assert RESTORED in body and "BANK_ACCOUNT_" not in body


def test_a_tool_call_the_model_makes_gets_the_original_values(proxy):
    status, body = post(proxy, "/v1/chat/completions", {
        "model": "mock-tool", "messages": [{"role": "user", "content": TICKET}],
        "tools": [{"type": "function", "function": {"name": "refund", "parameters": {"type": "object"}}}]})
    assert status == 200, body
    call = json.loads(body)["choices"][0]["message"]["tool_calls"][0]
    assert json.loads(call["function"]["arguments"]) == {"iban": IBAN}


def test_check_guardrail_blocks(proxy):
    status, body = post(proxy, "/v1/chat/completions", {
        "model": "mock", "guardrails": ["euredact-check"],
        "messages": [{"role": "user", "content": TICKET}]})
    assert status == 400, body
    assert "BANK_ACCOUNT" in body and IBAN not in body


def test_logging_integrations_get_the_redacted_request(proxy):
    """LiteLLM logs the request as the client sent it and the reply as
    restored; with logging_only the guardrail puts the tokens back in both,
    including the standard logging payload the integrations read."""
    post(proxy, "/v1/chat/completions", {"model": "mock", "messages": [{"role": "user", "content": TICKET}]})
    for _ in range(20):
        if proxy["log"].exists() and proxy["log"].read_text().strip():
            break
        time.sleep(0.5)
    entries = [json.loads(line) for line in proxy["log"].read_text().splitlines()]
    assert entries
    for entry in entries:
        assert IBAN not in json.dumps(entry), entry
