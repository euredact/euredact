"""The euRedact guardrail for the LiteLLM proxy (rules-engine#301).

Before the call it replaces the personal data in the request with reversible
tokens (``PERSON_NAME_K7Q2a``), or refuses the request when a type set to
``BLOCK`` is found. After the call it puts the original values back in the
reply, streamed or not. It runs through LiteLLM's unified ``apply_guardrail``
hook, so LiteLLM extracts and writes back the texts of every endpoint it
supports (chat completions, responses, Anthropic messages).

The mapping from tokens to original values stays in this object's memory,
keyed by LiteLLM's call id, and never in the request's metadata: LiteLLM hands
the metadata to its logging integrations.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import threading
import time
from typing import Literal, Mapping

from euredact import EntityType, EuRedact, restore
from euredact.cloud.client import CloudClient, CloudError, QuotaExceededError, RateLimitedError
from euredact.cloud.config import CLIENT_HEADER, DEFAULT_BASE_URL, CloudConfig
from litellm._logging import verbose_proxy_logger
from litellm.exceptions import BlockedPiiEntityError, GuardrailRaisedException
from litellm.integrations.custom_guardrail import CustomGuardrail
from litellm.types.guardrails import GuardrailEventHooks

from litellm_euredact._version import __version__
from litellm_euredact.streaming import restore_stream

MASK, BLOCK = "MASK", "BLOCK"
#: The key of ``pii_entities_config`` that sets every type not named.
ALL = "ALL"
#: Form letters a person's token may carry: one, or five with a token key.
_MAX_FORM_LETTERS = 5

#: Added to a request the guardrail put tokens in. Live, a model wrote a long
#: token without its prefix, or only its last letters, which cannot be
#: restored (rules-engine#301). ``{example}`` is a token from the request.
TOKEN_INSTRUCTION = (
    "The text contains placeholders for personal data, such as {example}. Write every "
    "placeholder exactly as it appears, character for character, including its prefix "
    "and its final letters. Never shorten, translate or rephrase a placeholder, never "
    "replace it with a name or value of your own, and do not guess anything about the "
    "person from it, such as their gender."
)


#: What ``unreachable_fallback`` may say, LiteLLM's names (its generic
#: guardrail API) and euRedact's own: ``rules`` falls back to Local Rules.
FALLBACKS = ("fail_closed", "fail_open", "rules")
#: Requests in flight to the service when the account does not say its plan's
#: cap: the gateway's default. More would only queue there.
DEFAULT_CONCURRENCY = 2


def explain(error: BaseException) -> str:
    """What went wrong with the euRedact service, for the client: the status
    and what to do, never the text or the key."""
    status = getattr(error, "status", None)
    if isinstance(error, RateLimitedError):
        return "euRedact is rate-limiting this API key; try again shortly"
    if isinstance(error, QuotaExceededError):
        return "the euRedact daily quota is used up"
    return {
        401: "the euRedact API key was not accepted",
        402: "the euRedact budget does not cover this request",
        413: "the text is too long for euRedact",
        422: "euRedact refused the request as invalid; check the guardrail's countries",
        502: "euRedact could not process the text",
        503: "euRedact has no capacity right now; try again later",
    }.get(status, "euRedact could not be reached" if status is None else f"euRedact answered HTTP {status}")


def _from_env(value: object) -> object:
    """``os.environ/NAME`` read from the environment, as LiteLLM's own
    settings are written; anything else as given."""
    if isinstance(value, str) and value.startswith("os.environ/"):
        return os.environ.get(value.removeprefix("os.environ/"))
    return value


def _https(url: str) -> str:
    """A base URL without a scheme means https://, as in the n8n node
    (rules-engine#295)."""
    url = url.strip().rstrip("/")
    return url if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE) else f"https://{url}"


class _Mappings:
    """Token mappings per LiteLLM call, held until the reply is restored.

    In memory only, bounded by age and count: a call whose reply never comes
    (a client that disconnects) must not keep its original values forever.
    """

    def __init__(self, ttl_seconds: float, max_calls: int = 10_000) -> None:
        self._ttl = ttl_seconds
        self._max = max_calls
        self._store: dict[str, tuple[float, dict[str, str]]] = {}
        self._lock = threading.Lock()

    def add(self, call_id: str, tokens: Mapping[str, str]) -> None:
        now = time.monotonic()
        with self._lock:
            for key in [k for k, (at, _) in self._store.items() if now - at > self._ttl]:
                del self._store[key]
            while len(self._store) >= self._max:
                del self._store[next(iter(self._store))]
            _, held = self._store.pop(call_id, (now, {}))
            self._store[call_id] = (now, {**held, **tokens})

    def get(self, call_id: str) -> dict[str, str]:
        with self._lock:
            entry = self._store.get(call_id)
            if entry is None or time.monotonic() - entry[0] > self._ttl:
                return {}
            return entry[1]

    def __len__(self) -> int:
        return len(self._store)


class EuredactGuardrail(CustomGuardrail):
    """Redact before the model, restore after it, or refuse a request.

    Settings, under the guardrail's ``litellm_params`` in ``config.yaml``:

    - ``euredact_mode``: ``rules`` (default, everything stays on the proxy) or
      ``cloud`` (the local rules first, then the euRedact service for names,
      addresses, health data and the rest).
    - ``countries``: the countries the texts belong to, e.g. ``["NL", "BE"]``.
      Optional; also per request (``extra_body``).
    - ``api_key``, ``api_base``: cloud mode. Default ``EUREDACT_API_KEY`` and
      ``https://api.euredact.dev``.
    - ``token_key``: a secret of at least 16 characters. The same value then
      gets the same token in every call, so a conversation keeps one token per
      person across turns. Without it, tokens are stable within one call.
    - ``pii_entities_config``: ``MASK`` or ``BLOCK`` per euRedact type, with
      ``ALL`` for every type not named (default ``MASK``). ``{ALL: BLOCK}``
      checks a request without changing it.
    - ``output_parse_pii``: restore the original values in the reply (default
      true).
    - ``exclude_types``, ``allowlist``: types and values never redacted.
    - ``unreachable_fallback``: when the euRedact service cannot be reached or
      refuses the call, ``fail_closed`` (default) refuses the request with
      HTTP 503 and says why, ``fail_open`` lets it through unmasked, ``rules``
      falls back to the local rules.
    - ``token_instruction``: tell the model to keep the tokens exactly as
      written (default true), after the system prompt or else at the end of
      the newest user message. False leaves the request as redacted; a string
      replaces the wording, with ``{example}`` for a token from the request.
    """

    def __init__(
        self,
        euredact_mode: Literal["rules", "cloud"] = "rules",
        countries: list[str] | str | None = None,
        api_key: str | None = None,
        api_base: str | None = None,
        token_key: str | None = None,
        pii_entities_config: Mapping[str, str] | None = None,
        output_parse_pii: bool = True,
        exclude_types: list[str] | None = None,
        allowlist: list[str] | None = None,
        unreachable_fallback: Literal["fail_closed", "fail_open", "rules"] = "fail_closed",
        token_instruction: bool | str = True,
        mapping_ttl_seconds: float = 600,
        **kwargs: object,
    ) -> None:
        kwargs.setdefault("supported_event_hooks", [
            GuardrailEventHooks.pre_call, GuardrailEventHooks.during_call, GuardrailEventHooks.post_call,
            GuardrailEventHooks.logging_only])
        super().__init__(**kwargs)
        # Streamed replies are restored by this guardrail's own
        # async_post_call_streaming_iterator_hook, on every endpoint: LiteLLM's
        # unified path drops a rewrite on /v1/responses and /v1/messages. With
        # this flag LiteLLM calls that hook for those streams too.
        self.mask_response_content = True

        if euredact_mode not in ("rules", "cloud"):
            raise ValueError(f"euredact_mode must be 'rules' or 'cloud', not {euredact_mode!r}")
        if unreachable_fallback not in FALLBACKS:
            raise ValueError(f"unreachable_fallback must be one of {', '.join(FALLBACKS)}, "
                             f"not {unreachable_fallback!r}")
        self.euredact_mode = euredact_mode
        self.countries = [countries] if isinstance(countries, str) else countries
        self.output_parse_pii = output_parse_pii
        self.exclude_types = exclude_types
        self.allowlist = allowlist
        self.unreachable_fallback = unreachable_fallback
        self.token_instruction = (TOKEN_INSTRUCTION if token_instruction is True
                                  else token_instruction or None)
        self.actions = self._actions(pii_entities_config or {})
        self.masks = MASK in self.actions.values()
        hooks = kwargs.get("event_hook")
        hooks = hooks if isinstance(hooks, (list, tuple)) else [hooks]
        if self.masks and "during_call" in {str(getattr(h, "value", h)) for h in hooks}:
            # It runs beside the model call, so the model would get the text
            # unmasked; it can only refuse.
            raise ValueError("mode during_call cannot mask what the model receives: use pre_call, "
                             "or set pii_entities_config ALL: BLOCK for a check that only refuses")
        token_key = _from_env(token_key)
        if token_key is not None and len(str(token_key)) < 16:
            raise ValueError("token_key must be at least 16 characters")
        self._token_key = token_key

        self._rules = EuRedact()
        self._cloud = None
        if euredact_mode == "cloud":
            key = _from_env(api_key) or os.environ.get("EUREDACT_API_KEY")
            if not key:
                raise ValueError("euredact_mode 'cloud' needs api_key or EUREDACT_API_KEY")
            base = _from_env(api_base) or os.environ.get("EUREDACT_BASE_URL") or DEFAULT_BASE_URL
            config = CloudConfig(api_key=str(key), base_url=_https(str(base)),
                                 headers={CLIENT_HEADER: f"litellm/{__version__}"})
            self._cloud = EuRedact(cloud_client=CloudClient(config))
            self._config = config
        self._mappings = _Mappings(mapping_ttl_seconds)
        self._concurrency: tuple[float, int] | None = None

    @staticmethod
    def _actions(config: Mapping[str, str]) -> dict[str, str]:
        """``pii_entities_config`` checked and completed: every type's action."""
        known = {t.value for t in EntityType}
        actions = {}
        for name, action in config.items():
            # LiteLLM hands these over as its own PiiAction enum.
            action = str(getattr(action, "value", action)).upper()
            if action not in (MASK, BLOCK):
                raise ValueError(f"pii_entities_config[{name!r}] must be MASK or BLOCK, not {action!r}")
            if name != ALL and name not in known:
                raise ValueError(f"pii_entities_config names an unknown euRedact type: {name!r}")
            actions[name] = action
        default = actions.pop(ALL, MASK)
        return {**{t: default for t in known}, **actions}

    def _call_id(self, request_data: Mapping[str, object], logging_obj: object) -> str | None:
        return request_data.get("litellm_call_id") or getattr(logging_obj, "litellm_call_id", None)

    async def _redact(self, text: str, countries: list[str] | None, token_key: str | bytes):
        options = dict(countries=countries or None, exclude_types=self.exclude_types,
                       allowlist=self.allowlist, cache=False)
        if self.masks:
            options.update(tokenize=True, token_key=token_key)
        if self._cloud is None:
            return await self._rules.aredact(text, mode="rules", **options)
        try:
            return await self._cloud.aredact(text, mode="cloud", **options)
        except CloudError as error:
            if self.unreachable_fallback == "rules":
                return await self._rules.aredact(text, mode="rules", **options)
            if self.unreachable_fallback == "fail_open":
                # Counts and types only: never the text.
                verbose_proxy_logger.critical(
                    "euRedact guardrail %s: %s (HTTP %s); fail_open lets the text through unmasked",
                    self.guardrail_name, explain(error), getattr(error, "status", None))
                return None
            raise GuardrailRaisedException(
                guardrail_name=self.guardrail_name, status_code=503, should_wrap_with_default_message=False,
                message=f"euRedact guardrail {self.guardrail_name}: {explain(error)}. "
                        "The request was not sent to the model.") from error

    async def _parallel(self) -> int:
        """How many texts go to the service at once: the account's plan cap
        (``/v1/account``, read once every ten minutes), else the gateway's
        default. Local rules run one text at a time."""
        if self._cloud is None:
            return 1
        now = time.monotonic()
        if self._concurrency is None or now - self._concurrency[0] > 600:
            cap = DEFAULT_CONCURRENCY
            try:
                import httpx
                async with httpx.AsyncClient(timeout=10) as client:
                    answer = await client.get(
                        f"{self._config.base_url}/v1/account",
                        headers={"Authorization": f"Bearer {self._config.api_key}", **self._config.headers})
                if answer.status_code == 200:
                    value = ((answer.json() or {}).get("limits") or {}).get("max_concurrent")
                    if isinstance(value, int) and value > 0:
                        cap = value
            except Exception as error:  # the default is safe: more would only queue
                verbose_proxy_logger.debug("euRedact guardrail: plan cap not read (%s)", type(error).__name__)
            self._concurrency = (now, cap)
        return self._concurrency[1]

    async def apply_guardrail(self, inputs, request_data, input_type, logging_obj=None):
        texts = list(inputs.get("texts") or [])
        calls = [c for c in inputs.get("tool_calls") or [] if isinstance(_arguments(c), str)]
        if not texts and not calls:
            return inputs
        call_id = self._call_id(request_data, logging_obj)
        if input_type == "request":
            return await self._on_request(inputs, texts, calls, request_data, call_id)
        return self._on_response(inputs, texts, calls, call_id)

    async def _on_request(self, inputs, texts, calls, request_data, call_id):
        extra = self.get_guardrail_dynamic_request_body_params(request_data) or {}
        countries = extra.get("countries", self.countries)
        if isinstance(countries, str):
            countries = [countries]
        # One key for the whole call: the same value gets the same token in
        # every message of the request, so the model sees one person.
        token_key = self._token_key or secrets.token_bytes(32)
        tokens = {}
        slots = asyncio.Semaphore(await self._parallel())

        async def redact(text):
            async with slots:
                result = await self._redact(text, countries, token_key)
            if result is None:  # fail_open: through as it is
                return text
            for detection in result.detections:
                kind = getattr(detection.entity_type, "value", detection.entity_type)
                if self.actions.get(kind, MASK) == BLOCK:
                    raise BlockedPiiEntityError(entity_type=kind, guardrail_name=self.guardrail_name)
            tokens.update(result.tokens)
            return result.redacted_text

        # At once, up to the plan's cap: a conversation of twenty messages is
        # not twenty calls one after the other.
        redacted = list(await asyncio.gather(*(redact(text) for text in texts)))
        # The arguments of earlier tool calls in the conversation, which the
        # model sees as well.
        arguments = list(await asyncio.gather(*(_in_json_strings(_arguments(c), redact) for c in calls)))
        if not self.masks:
            return inputs
        if tokens and call_id:
            self._mappings.add(call_id, tokens)
        if texts:
            if tokens and self.token_instruction:
                self._instruct(redacted, inputs.get("structured_messages"), tokens)
            inputs["texts"] = redacted
        for call, value in zip(calls, arguments):
            _set_arguments(call, value)
        return inputs

    def _instruct(self, texts: list[str], messages: object, tokens: Mapping[str, str]) -> None:
        """Add the token instruction to *texts*, in place: after the system
        prompt when the request has one, else at the end of the newest user
        message. LiteLLM lists the texts in message order, the system prompt
        first on every endpoint (``instructions`` on /v1/responses,
        ``system`` on /v1/messages)."""
        # A person's form as the example, the kind a model garbled.
        example = next((t for t in tokens if t[-1].islower()), next(iter(tokens)))
        note = self.token_instruction.replace("{example}", example)
        roles = [m.get("role") if isinstance(m, dict) else getattr(m, "role", None)
                 for m in (messages or [])]
        if roles and roles[0] in ("system", "developer"):
            texts[0] = f"{texts[0]}\n\n{note}"
            return
        at = len(texts) - 1
        if len(roles) == len(texts) and "user" in roles:
            at = max(i for i, role in enumerate(roles) if role == "user")
        texts[at] = f"{texts[at]}\n\n{note}"

    async def async_logging_hook(self, kwargs, result, call_type):
        """Mask what LiteLLM hands its logging integrations (mode includes
        logging_only). LiteLLM logs the request as the client sent it and
        the reply as restored, so both carry the original values. With a
        mapping from this call's redaction, each value goes back to its token,
        as the model saw it; without one, the logged texts are redacted."""
        tokens = dict(self._mappings.get(kwargs.get("litellm_call_id") or ""))
        token_key = self._token_key or secrets.token_bytes(32)
        for get, put in _logged_texts(kwargs, result):
            text = get()
            if tokens:
                put(_replace_values(text, tokens))
            elif text:
                masked = await self._redact(text, self.countries, token_key)
                if masked is not None:
                    put(masked.redacted_text)
                    tokens.update(masked.tokens)
        if tokens:
            # The reply of every endpoint, and the standard logging payload,
            # which LiteLLM built before this hook from the same request and
            # reply.
            result = _replace_in(result, tokens)
            if "standard_logging_object" in kwargs:
                kwargs["standard_logging_object"] = _replace_in(kwargs["standard_logging_object"], tokens)
        return kwargs, result

    def _on_response(self, inputs, texts, calls, call_id):
        tokens = self._mappings.get(call_id) if (self.output_parse_pii and call_id) else {}
        if not tokens:
            return inputs
        # A tool call the model makes runs on the client's side, with the
        # original values.
        for call in calls:
            _set_arguments(call, _in_json_strings_sync(_arguments(call), lambda t: restore(t, tokens)))
        if texts:
            inputs["texts"] = [restore(text, tokens) for text in texts]
        return inputs

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data):
        """A streamed reply restored as it arrives, on chat completions,
        responses and Anthropic messages (see :mod:`litellm_euredact.streaming`)."""
        call_id = self._call_id(request_data or {}, None)
        tokens = self._mappings.get(call_id) if (self.output_parse_pii and call_id) else {}
        if not tokens:
            async for item in response:
                yield item
            return
        async for item in restore_stream(response, tokens):
            yield item


def _arguments(call: object) -> object:
    """A tool call's arguments, from LiteLLM's dict or object form."""
    function = call.get("function") if isinstance(call, dict) else getattr(call, "function", None)
    return function.get("arguments") if isinstance(function, dict) else getattr(function, "arguments", None)


def _set_arguments(call: object, value: str) -> None:
    function = call.get("function") if isinstance(call, dict) else getattr(call, "function", None)
    if isinstance(function, dict):
        function["arguments"] = value
    else:
        function.arguments = value


async def _in_json_strings(arguments: str, change) -> str:
    """Tool-call *arguments* with *change* (async) applied to each string in
    the JSON, so a value with a quote or a line break stays valid JSON; as
    plain text when they do not parse."""
    try:
        parsed = json.loads(arguments)
    except ValueError:
        return await change(arguments)

    async def walk(value):
        if isinstance(value, str):
            return await change(value) if value else value
        if isinstance(value, dict):
            return {k: await walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [await walk(v) for v in value]
        return value

    return json.dumps(await walk(parsed), ensure_ascii=False)


def _in_json_strings_sync(arguments: str, change) -> str:
    try:
        parsed = json.loads(arguments)
    except ValueError:
        return change(arguments)

    def walk(value):
        if isinstance(value, str):
            return change(value)
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    return json.dumps(walk(parsed), ensure_ascii=False)


def _replace_values(text: str, tokens: Mapping[str, str]) -> str:
    """*text* with every original value in *tokens* back as its token, the
    longest first so a value inside another is not replaced short."""
    for token, value in sorted(tokens.items(), key=lambda kv: len(kv[1]), reverse=True):
        if value:
            text = text.replace(value, token)
    return text


def _replace_in(value: object, tokens: Mapping[str, str], _seen: set | None = None) -> object:
    """*value* with :func:`_replace_values` applied to every string in it:
    dicts and lists rebuilt, LiteLLM's response objects (pydantic models)
    changed in place, so every endpoint's reply shape is covered."""
    if isinstance(value, str):
        return _replace_values(value, tokens)
    if isinstance(value, dict):
        return {k: _replace_in(v, tokens, _seen) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_replace_in(v, tokens, _seen) for v in value)
    fields = getattr(type(value), "model_fields", None)
    if fields is not None:
        seen = _seen if _seen is not None else set()
        if id(value) in seen:
            return value
        seen.add(id(value))
        names = set(fields) | set(getattr(value, "__pydantic_extra__", None) or {})
        for name in names:
            try:
                current = getattr(value, name)
                replaced = _replace_in(current, tokens, seen)
                if replaced is not current:
                    setattr(value, name, replaced)
            except (AttributeError, TypeError, ValueError):
                continue
    return value


def _logged_texts(kwargs: dict, result: object):
    """Every text LiteLLM is about to log, as (getter, setter) pairs: the
    request's messages and input, and the reply's message contents and
    tool-call arguments."""
    def item(container, key):
        return (lambda: container[key]), (lambda v: container.__setitem__(key, v))

    def attr(obj, name):
        return (lambda: getattr(obj, name)), (lambda v: setattr(obj, name, v))

    slots = []
    for message in kwargs.get("messages") or []:
        if not isinstance(message, dict):
            continue
        content = message.get("content")
        if isinstance(content, str):
            slots.append(item(message, "content"))
        elif isinstance(content, list):
            slots += [item(part, "text") for part in content
                      if isinstance(part, dict) and isinstance(part.get("text"), str)]
    if isinstance(kwargs.get("input"), str):
        slots.append(item(kwargs, "input"))
    for choice in getattr(result, "choices", None) or []:
        message = getattr(choice, "message", None) or getattr(choice, "delta", None)
        if message is None:
            continue
        if isinstance(getattr(message, "content", None), str):
            slots.append(attr(message, "content"))
        for call in getattr(message, "tool_calls", None) or []:
            function = getattr(call, "function", None)
            if isinstance(getattr(function, "arguments", None), str):
                slots.append(attr(function, "arguments"))
    return slots


def _unfinished_tail(text: str, tokens: Mapping[str, str]) -> int:
    """How many characters at the end of *text* may still become a token.

    A streamed reply arrives in pieces: ``PERSON_NA`` now, ``ME_K7Q2a`` next.
    Whatever ends the text and could be the start of a token, in any case, is
    held back until the next piece shows what it is. A person's complete token
    is held too, since a form letter may still follow it; any other complete
    token is released.
    """
    lowered = [t.lower() for t in tokens]
    # A person's id: a token that others extend with form letters.
    persons = [t for t in lowered
               if any(o != t and o.startswith(t) and o[len(t):].isalpha() for o in lowered)]
    longest = max(map(len, lowered)) + _MAX_FORM_LETTERS
    low = text.lower()
    for start in range(max(0, len(low) - longest), len(low)):
        tail = low[start:]
        if any(t != tail and t.startswith(tail) for t in lowered):
            return len(low) - start
        if any(tail.startswith(p) and tail[len(p):].isalpha() for p in persons):
            return len(low) - start
    return 0
