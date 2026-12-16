# litellm-euredact

A [LiteLLM proxy](https://docs.litellm.ai/docs/simple_proxy) guardrail that
detects and masks personal data before a request reaches the model. euRedact
replaces the personal data it finds in the request with tokens, and puts the
original values back in the reply:

```
client:  "Ik ben Bas Verhoeven, IBAN NL91 ABNA 0417 1643 00. Waar blijft mijn geld?"
model:   "Ik ben PERSON_NAME_K7Q2a, IBAN BANK_ACCOUNT_RSPV9DC68CQH. Waar blijft mijn geld?"
reply:   "Beste PERSON_NAME_K7Q2a, de terugbetaling naar BANK_ACCOUNT_RSPV9DC68CQH is verwerkt."
client:  "Beste Bas Verhoeven, de terugbetaling naar NL91 ABNA 0417 1643 00 is verwerkt."
```

It can also refuse a request when it contains a type you mark `BLOCK`, for
example a national ID number.

- **Local Rules** run inside the proxy, and nothing is sent anywhere. They find
  the identifiers of 31 European countries, with their checksums: IBANs,
  national IDs, phone numbers, e-mail addresses and more.
- **Cloud mode** also uses the euRedact service, which finds names, addresses,
  health data and the other kinds a pattern cannot. It is sent only the text the
  Local Rules have already masked.

## Install

```bash
pip install litellm-euredact
```

Install it into the environment the proxy runs in. It needs euredact 1.3 or
later.

## Configure

In the proxy's `config.yaml`:

```yaml
guardrails:
  - guardrail_name: euredact
    litellm_params:
      guardrail: litellm_euredact.EuredactGuardrail
      mode: [pre_call, post_call, logging_only]
      default_on: true
      euredact_mode: cloud                 # or rules (the default)
      api_key: os.environ/EUREDACT_API_KEY
      countries: ["NL", "BE"]
      token_key: os.environ/EUREDACT_TOKEN_KEY
```

`mode` says where the guardrail runs:

| Mode | What it does |
|---|---|
| `pre_call` | Redacts the request before the model sees it, or refuses it (`BLOCK`). |
| `post_call` | Restores the original values in the reply. |
| `logging_only` | Masks what LiteLLM hands its logging integrations (Langfuse, Datadog and others). Without it, those integrations get the original values: LiteLLM logs the request as the client sent it, and the reply as restored. Together with `pre_call`, the logged copy shows the same tokens the model saw. |
| `during_call` | Checks the request while the model runs. It can only refuse, not mask, so it is accepted only for a check (`pii_entities_config: {ALL: BLOCK}`); otherwise the proxy does not start the guardrail. |

Settings:

| Setting | Default | Description |
|---|---|---|
| `euredact_mode` | `rules` | `rules`: Local Rules only, so nothing leaves the proxy. `cloud`: the euRedact service as well. |
| `countries` | none | The countries the texts belong to, at most 16. Optional: without any, the rules look for every country, and Cloud mode infers them. Can also be set per request (see below). |
| `api_key` | `EUREDACT_API_KEY` | For Cloud mode. `os.environ/NAME` reads an environment variable. |
| `api_base` | `https://api.euredact.dev` | Set it only for a gateway of your own. Without a scheme, `https://` is assumed. `http://` is allowed only to localhost. |
| `token_key` | none | A secret of at least 16 characters. With it, a value gets the same token in every call, so a conversation keeps one token per person across turns. Without it, a value keeps its token only within one call. |
| `pii_entities_config` | every type `MASK` | `MASK` or `BLOCK` per euRedact type. `ALL` sets every type not named. |
| `output_parse_pii` | `true` | Restore the original values in the reply. |
| `exclude_types` | none | euRedact types that are never redacted. |
| `allowlist` | none | Values that are never redacted, such as your own company name. |
| `token_instruction` | `true` | Tells the model to keep every token exactly as written, and not to make up a name or value for one. The instruction goes after the system prompt, or at the end of the newest user message if there is none. `false` turns it off. A string replaces the wording; `{example}` in it becomes a token from the request. |
| `unreachable_fallback` | `fail_closed` | What happens when the euRedact service cannot be reached or refuses the call (see below): `fail_closed` refuses the request, `fail_open` lets it through unmasked, `rules` falls back to Local Rules. The first two are LiteLLM's own names. |
| `mapping_ttl_seconds` | `600` | How long the guardrail keeps a call's tokens and their original values, waiting for the reply. |

### Refuse instead of redact

```yaml
      pii_entities_config:
        NATIONAL_ID: BLOCK
        PASSPORT: BLOCK
```

With this, everything is redacted as usual, but a request containing a national
ID or passport number is refused. The client gets HTTP 400, which names the type
and never the value. With `ALL: BLOCK` the guardrail becomes a check: it refuses
any personal data and never changes a request.

A blocking guardrail next to a redacting one must see the request as the client
sent it. Otherwise it would see tokens where the other guardrail already
replaced the values. LiteLLM's `scan_raw_request: true` gives it the original
request:

```yaml
  - guardrail_name: euredact-check
    litellm_params:
      guardrail: litellm_euredact.EuredactGuardrail
      mode: pre_call
      scan_raw_request: true
      pii_entities_config:
        ALL: BLOCK
```

### When the euRedact service fails

With `fail_closed`, the client gets HTTP 503, with what went wrong and "The
request was not sent to the model". The message never includes the text or the
key.

| The service | The message says |
|---|---|
| cannot be reached, or does not answer in time | euRedact could not be reached |
| refuses the API key (401) | the euRedact API key was not accepted |
| refuses for the budget (402) | the euRedact budget does not cover this request |
| refuses for the daily quota (429) | the euRedact daily quota is used up |
| is still rate-limiting after three retries (429) | euRedact is rate-limiting this API key |
| finds the text too long, even split into parts (413) | the text is too long for euRedact |
| refuses the request as invalid (422) | euRedact refused the request as invalid; check the guardrail's countries |
| fails to process the text (502) | euRedact could not process the text |
| has no capacity, after three retries (503) | euRedact has no capacity right now |

With `fail_open`, the request goes to the model unmasked. The proxy logs this
as critical, with the reason and never the text.

### How many requests at once

The texts of one request (each message, each earlier tool call) go to the
euRedact service at the same time, up to your plan's concurrency, which the
guardrail reads from your account every ten minutes. If the account does not
state it, the guardrail sends two at a time. More would only wait in the
service's queue.

### Per request

A request can name a guardrail with its own settings, in LiteLLM's usual way:

```json
{"model": "gpt-4o", "messages": [...],
 "guardrails": [{"euredact": {"extra_body": {"countries": ["DE"]}}}]}
```

### Coming from Presidio

Where a setting means the same as in LiteLLM's Presidio guardrail, it has the
same name: `mode`, `pii_entities_config` (with euRedact's types),
`output_parse_pii` and `logging_only`. What differs:

- **Nothing to deploy.** Local Rules run inside the guardrail. Presidio needs
  its analyzer and anonymizer containers.
- **The mapping stays in the guardrail.** Presidio keeps its placeholder mapping
  in the request's metadata, which LiteLLM hands its logging integrations.
  litellm-euredact keeps it in memory, per call, for `mapping_ttl_seconds`.
- **One person, one token.** In Cloud mode, the forms of one person's name share
  a token, with a letter for each form (`PERSON_NAME_K7Q2a`, `…b`). The model
  sees they are one person, and each form comes back in the reply.
- **Streamed replies stay streamed**, on all three endpoints. The guardrail
  holds back only text at the end that could still turn out to be a token.
  Presidio collects the whole chat reply first.

## What it covers

It works through LiteLLM's unified guardrail hook, on `/v1/chat/completions`,
`/v1/responses` and `/v1/messages`, and covers:

- message content, both strings and text parts;
- system prompts;
- tool calls. An earlier call's arguments are redacted. A tool call the model
  makes gets the original values back, as valid JSON, since your client runs
  it.

Streamed replies are restored by the guardrail itself, on all three endpoints.
LiteLLM's own streaming path writes a guardrail's change into the stream only
on `/v1/chat/completions`.

Tested live, in LiteLLM proxy 1.112 with Cloud mode and Mistral
(`mistral-small-latest`):

- the model saw only tokens, and the client got the original values back on
  all three endpoints, streamed and not;
- a streamed reply still arrives in pieces;
- a tool call the model made had the original values in its arguments;
- in a second turn, the model saw the same tokens as in the first;
- `BLOCK`, together with `scan_raw_request`, refused the request with HTTP 400;
- nothing LiteLLM handed a logging callback contained an original value.

`make litellm` runs the same cases with a mock model, without keys.

## Caveats

- **LiteLLM skips a guardrail it cannot load.** This guardrail refuses some
  settings at startup: an unknown type in `pii_entities_config`, a `token_key`
  under 16 characters, or Cloud mode without a key. LiteLLM then logs "Skipping
  guardrail … proxy is starting WITHOUT this guardrail", and the proxy runs
  without it. Check the proxy's log after changing the configuration.
- **Several proxy workers.** Each worker keeps its own mappings. A request and
  its reply go through the same worker, so restoring is not affected.
- **Tokens hide gender** as well as names, so a model has to guess salutations
  such as "Herr" or "Frau". Ask for gender-neutral replies in the prompt.
- **A model may garble a token.** With a `token_key`, a person's token is long
  (`PERSON_NAME_` and 17 characters). Twice in testing, Mistral wrote one
  without its `PERSON_NAME_` prefix, or wrote only its last letters, and such a
  token cannot be restored. `token_instruction` is there for this. In a live
  comparison (5 prompts, each run 4 times), Mistral's replies were complete 20
  times out of 20 with the instruction, against 17 out of 20 without it. The
  misses without it were placeholders the model made up (`[BEDRAG]`) and one
  reply that left out the name. The sample is small. Check replies before
  relying on them.

## Development

The guardrail is developed in the euRedact monorepo, under
`integrations/litellm`:

```bash
make litellm     # ruff, the unit tests, and the real proxy with a mock model
```

## Licence

MIT. See [LICENSE](LICENSE).
