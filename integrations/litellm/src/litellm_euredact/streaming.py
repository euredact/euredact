"""Restoring a streamed reply, on every endpoint the guardrail covers.

LiteLLM's own streaming path writes a guardrail's rewrite into the stream only
for chat completions; on /v1/responses and /v1/messages it drops it, and the
client got the tokens (found live, rules-engine#301). So the guardrail restores
streams itself, in the three shapes they reach it:

- chat completions: ``ModelResponseStream`` chunks, text in
  ``choices[i].delta.content`` and tool-call arguments in
  ``delta.tool_calls[j].function.arguments``;
- responses: typed events, text in ``response.output_text.delta`` events and
  arguments in ``response.function_call_arguments.delta``, then ``.done`` and
  ``response.completed`` events carrying the whole text;
- Anthropic messages: server-sent-event bytes, text in ``text_delta`` and
  arguments in ``input_json_delta`` of ``content_block_delta`` frames.

Each piece of text releases what is certain at once and holds back what could
still become a token (:func:`~litellm_euredact.guardrail._unfinished_tail`).
The newest piece is held one step: when the stream moves on (a done event, the
end of a block, a finish chunk, the end of the stream), the held-back text is
added to it before it goes out. No events are invented.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterable, AsyncIterator, Callable, Mapping

from euredact import restore

TEXT, ARGUMENTS = "text", "arguments"


class _Restorer:
    """The text pending per piece of the reply (a choice, an output part, a
    content block), restored as far as it is certain."""

    def __init__(self, tokens: Mapping[str, str]) -> None:
        from litellm_euredact.guardrail import _unfinished_tail

        self._tail = _unfinished_tail
        self._tokens = dict(tokens)
        # Inside JSON a value must be escaped: a quote or a line break in an
        # original value would end the string.
        self._json_tokens = {t: json.dumps(v, ensure_ascii=False)[1:-1] for t, v in tokens.items()}
        self._pending: dict[object, str] = {}

    def _restore(self, text: str, kind: str) -> str:
        return restore(text, self._json_tokens if kind == ARGUMENTS else self._tokens)

    def feed(self, key: object, kind: str, piece: str) -> str:
        text = self._pending.get(key, "") + piece
        cut = len(text) - self._tail(text, self._tokens)
        self._pending[key] = text[cut:]
        return self._restore(text[:cut], kind)

    def flush(self, key: object, kind: str) -> str:
        return self._restore(self._pending.pop(key, ""), kind)

    def whole(self, text: str, kind: str) -> str:
        return self._restore(text, kind)


# A slot: (key, kind, get, set) for one piece of text in one stream item.
Slot = tuple[object, str, Callable[[], str], Callable[[str], None]]


def _attr(obj: object, name: str):
    return (lambda: getattr(obj, name)), (lambda v: setattr(obj, name, v))


def _item(container: dict, name: str):
    return (lambda: container[name]), (lambda v: container.__setitem__(name, v))


def _chat_slots(chunk: object) -> list[Slot]:
    slots: list[Slot] = []
    for choice in getattr(chunk, "choices", None) or []:
        delta = getattr(choice, "delta", None)
        index = getattr(choice, "index", 0)
        if delta is None:
            continue
        if isinstance(getattr(delta, "content", None), str) and delta.content:
            slots.append((("chat", index), TEXT, *_attr(delta, "content")))
        for call in getattr(delta, "tool_calls", None) or []:
            function = getattr(call, "function", None)
            if isinstance(getattr(function, "arguments", None), str) and function.arguments:
                key = ("call", index, getattr(call, "index", 0))
                slots.append((key, ARGUMENTS, *_attr(function, "arguments")))
    return slots


def _event_type(event: object) -> str:
    kind = getattr(event, "type", None)
    return str(getattr(kind, "value", kind))


def _responses_slots(event: object) -> list[Slot]:
    kind = _event_type(event)
    key = (getattr(event, "output_index", 0), getattr(event, "content_index", 0))
    if kind == "response.output_text.delta" and isinstance(getattr(event, "delta", None), str):
        return [(("text", *key), TEXT, *_attr(event, "delta"))]
    if kind == "response.function_call_arguments.delta" and isinstance(getattr(event, "delta", None), str):
        return [(("call", *key), ARGUMENTS, *_attr(event, "delta"))]
    return []


def _restore_in(value: object, restorer: _Restorer, kind: str = TEXT, _seen: set | None = None) -> object:
    """Every string in *value* restored whole: a done or completed event's
    full text. A field named ``arguments`` is JSON."""
    if isinstance(value, str):
        return restorer.whole(value, kind)
    if isinstance(value, dict):
        return {k: _restore_in(v, restorer, ARGUMENTS if k == "arguments" else kind, _seen)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_restore_in(v, restorer, kind, _seen) for v in value)
    fields = getattr(type(value), "model_fields", None)
    if fields is not None:
        seen = _seen if _seen is not None else set()
        if id(value) in seen:
            return value
        seen.add(id(value))
        for name in set(fields) | set(getattr(value, "__pydantic_extra__", None) or {}):
            try:
                current = getattr(value, name)
                replaced = _restore_in(current, restorer, ARGUMENTS if name == "arguments" else kind, seen)
                if replaced is not current:
                    setattr(value, name, replaced)
            except (AttributeError, TypeError, ValueError):
                continue
    return value


async def _restore_items(items: AsyncIterable[object], restorer: _Restorer,
                         slots_of: Callable[[object], list[Slot]],
                         whole: Callable[[object], None]) -> AsyncIterator[object]:
    """The one algorithm for every shape: restore each piece as far as it is
    certain, hold the newest text item one step, and add what was held back
    to it when the stream moves on."""
    held: object | None = None
    held_slots: list[Slot] = []

    def flush(slots: list[Slot], keep: set) -> None:
        for key, kind, get, put in slots:
            if key not in keep:
                put(get() + restorer.flush(key, kind))

    async for item in items:
        slots = slots_of(item)
        if slots:
            for key, kind, get, put in slots:
                put(restorer.feed(key, kind, get()))
            if held is not None:
                # The held item's pieces that continue in this one keep
                # their text pending.
                flush(held_slots, {key for key, *_ in slots})
                yield held
            held, held_slots = item, slots
            continue
        if held is not None:
            flush(held_slots, set())
            yield held
            held, held_slots = None, []
        whole(item)
        yield item
    if held is not None:
        flush(held_slots, set())
        yield held


async def restore_chat(chunks: AsyncIterable[object], tokens: Mapping[str, str]) -> AsyncIterator[object]:
    async for chunk in _restore_items(chunks, _Restorer(tokens), _chat_slots, lambda _: None):
        yield chunk


async def restore_responses(events: AsyncIterable[object],
                            tokens: Mapping[str, str]) -> AsyncIterator[object]:
    restorer = _Restorer(tokens)

    def whole(event: object) -> None:
        # done and completed events carry the whole text (or arguments) again.
        if _event_type(event).startswith("response.") and not _event_type(event).endswith(".delta"):
            _restore_in(event, restorer)

    async for event in _restore_items(events, restorer, _responses_slots, whole):
        yield event


class _Frame:
    """One server-sent event of an Anthropic messages stream."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.event: str | None = None
        self.data: dict | None = None
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith("event:"):
                self.event = line[6:].strip()
            elif line.startswith("data:"):
                try:
                    self.data = json.loads(line[5:].strip())
                except ValueError:
                    self.data = None

    def encode(self) -> bytes:
        if self.data is None:
            return self.raw
        head = f"event: {self.event}\n" if self.event else ""
        return f"{head}data: {json.dumps(self.data, ensure_ascii=False)}\n\n".encode()


def _anthropic_slots(frame: object) -> list[Slot]:
    data = frame.data if isinstance(frame, _Frame) else None
    if not data or data.get("type") != "content_block_delta":
        return []
    delta, index = data.get("delta") or {}, data.get("index", 0)
    if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
        return [(("text", index), TEXT, *_item(delta, "text"))]
    if delta.get("type") == "input_json_delta" and isinstance(delta.get("partial_json"), str):
        return [(("json", index), ARGUMENTS, *_item(delta, "partial_json"))]
    return []


async def _frames(chunks: AsyncIterable[object]) -> AsyncIterator[object]:
    """Whole frames from byte chunks, whatever their boundaries; anything that
    is not bytes passes as it is."""
    buffer = b""
    async for chunk in chunks:
        if not isinstance(chunk, (bytes, bytearray)):
            if buffer:
                yield _Frame(buffer)
                buffer = b""
            yield chunk
            continue
        buffer += bytes(chunk).replace(b"\r\n", b"\n")
        while b"\n\n" in buffer:
            raw, buffer = buffer.split(b"\n\n", 1)
            yield _Frame(raw + b"\n\n")
    if buffer:
        yield _Frame(buffer)


async def restore_anthropic(chunks: AsyncIterable[object],
                            tokens: Mapping[str, str]) -> AsyncIterator[object]:
    restorer = _Restorer(tokens)

    def whole(frame: object) -> None:
        if isinstance(frame, _Frame) and frame.data is not None:
            frame.data = _restore_in(frame.data, restorer)

    async for frame in _restore_items(_frames(chunks), restorer, _anthropic_slots, whole):
        yield frame.encode() if isinstance(frame, _Frame) else frame


async def restore_stream(chunks: AsyncIterable[object], tokens: Mapping[str, str]) -> AsyncIterator[object]:
    """A streamed reply restored, whichever of the three shapes it has,
    recognised from its first item."""
    iterator = chunks.__aiter__()
    try:
        first = await iterator.__anext__()
    except StopAsyncIteration:
        return

    async def rest():
        yield first
        async for item in iterator:
            yield item

    if isinstance(first, (bytes, bytearray)):
        restored = restore_anthropic(rest(), tokens)
    elif getattr(first, "choices", None) is not None or type(first).__name__ == "ModelResponseStream":
        restored = restore_chat(rest(), tokens)
    else:
        restored = restore_responses(rest(), tokens)
    async for item in restored:
        yield item
