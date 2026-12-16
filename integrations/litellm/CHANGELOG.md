# Changelog

All notable changes to `litellm-euredact`.

## Unreleased

### Added

- **A first version of the euRedact guardrail for the LiteLLM proxy**
  *(rules-engine#301)*. It is not on PyPI yet, because it needs euredact 1.3.
  - **Redact:** before the call, personal data in the request becomes
    reversible tokens. This covers message content, system prompts and
    earlier tool calls' arguments, on `/v1/chat/completions`, `/v1/responses`
    and `/v1/messages`.
  - **Restore:** the reply gets the original values back. That includes
    streamed replies on all three endpoints, which still arrive in pieces, and
    the arguments of a tool call the model makes, kept as valid JSON. The
    guardrail restores streams itself, because LiteLLM's own streaming path
    drops a guardrail's change on `/v1/responses` and `/v1/messages`.
  - **Token instruction:** when the guardrail has put tokens in a request, it
    tells the model to keep every token exactly as written, after the system
    prompt or else at the end of the newest user message. It can be turned off
    or reworded (`token_instruction`). Live with Mistral, replies were complete
    20 times out of 20 with it, against 17 out of 20 without it.
  - **Check:** `pii_entities_config` sets `MASK` or `BLOCK` per euRedact type.
    A request with a `BLOCK` type is refused with HTTP 400, naming only the
    type.
  - **Logging:** with `logging_only`, what LiteLLM hands its logging
    integrations carries the tokens the model saw, never the original values.
  - **Settings:** Local Rules or Cloud mode, countries (also per request), a
    token key for tokens that stay the same across calls, ignored types and an
    allowlist.
  - **When the service fails:** `unreachable_fallback`, with LiteLLM's names.
    `fail_closed` refuses with HTTP 503 and says why (unreachable, key, budget,
    quota, rate limit, size, validation, inference, capacity), never including
    the text. `fail_open` lets the text through unmasked. `rules` falls back to
    Local Rules.
  - **At once:** the texts of a request go to the service in parallel, up to
    the plan's concurrency as the account states it, otherwise two at a time.
  - **`during_call`:** refused at startup unless the guardrail only blocks,
    since running beside the model call it cannot mask.
  - **The mapping:** kept in the guardrail's memory, per call. It is never put
    in request metadata.
