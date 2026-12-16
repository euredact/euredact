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
    token key for tokens that stay the same across calls, ignored types, an
    allowlist, and what to do when the euRedact service cannot be reached.
  - **The mapping:** kept in the guardrail's memory, per call. It is never put
    in request metadata.
