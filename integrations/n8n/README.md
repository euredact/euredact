# n8n-nodes-euredact

An [n8n](https://n8n.io) community node for [euRedact](https://euredact.dev):
detect, redact and restore personal data (PII) in the text your workflows
handle, such as tickets, emails, form submissions and documents, before it
reaches an LLM, a CRM or a log.

- **Local rules** run on your n8n instance and send nothing anywhere. They
  find identifiers with a shape, in 31 European countries: IBANs, national ID
  numbers, tax and social-security numbers, phone numbers, email addresses,
  licence plates, card numbers and more.
- **Cloud** runs the same rules first, on your instance, and sends only the
  text they leave to the euRedact service. The service also finds what has no
  shape: names, addresses, employers, health details.

The euRedact rules engine is bundled into the node. It has no dependencies
and needs no account.

## Installation

In n8n: **Settings → Community Nodes → Install**, and enter
`n8n-nodes-euredact`. See n8n's guide to
[installing community nodes](https://docs.n8n.io/integrations/community-nodes/installation/).

## Operations

| Operation | What it does | Output |
|---|---|---|
| **Detect** | Lists the personal data in the text, without changing it. | `detections`: an array of `{ type, text, start, end, source, rule }` |
| **Redact** | Replaces the personal data in the text. | `redacted`: the text; with reversible tokens also `tokens`, the mapping |
| **Restore** | Puts the original values back in place of the tokens a Redact step wrote. | `restored`: the text |

Each output item keeps the input item's fields and adds the result. The
**Output Field** option renames the field.

### Parameters

| Parameter | Operations | Description |
|---|---|---|
| **Text** | all | The text to process, usually an expression such as `{{ $json.body }}`. |
| **Mode** | Detect, Redact | **Local Rules** (default) or **Cloud**. Cloud needs a euRedact credential. |
| **Countries** | Detect, Redact | The countries the text belongs to, picked from the 31 the rules cover (an expression may give codes: `NL, BE`; `GB` and `GR` are read as `UK` and `EL`). Optional for local rules, where it improves ranking. Cloud mode needs exactly one. |
| **Replacement** | Redact | **Label** `[EMAIL]`, **Mask** `***@*******.**`, **Partial** `**** **** **** 7034`, or **Reversible Token** `EMAIL_K7Q2` with a mapping for Restore. |
| **Same Token in Every Item** | Redact, tokens | Derives each token from the credential's token key. One value then gets the same token in every item and every execution, so mappings from several items or chat turns can be merged. |
| **Tokens** | Restore | The Redact step's whole output, `{{ $('Redact').item.json }}` by the Redact node's name, or only its mapping, `{{ $('Redact').item.json.tokens }}`. With the whole output, a sentence the reply changed gets each person's full name; with the mapping, every value comes back exactly. Default `{{ $json.tokens }}`. |

Options:

| Option | Description |
|---|---|
| **Allowlist** | Comma-separated values never to redact, such as your own company name. |
| **Detect Dates of Birth** | Off by default: most dates in business text are not birth dates. |
| **Group Name Forms** | Cloud and tokens only. The forms of one person's name share one token with a letter each (`PERSON_NAME_K7Q2a`, `PERSON_NAME_K7Q2b`). Turn it off for one token per exact text. |
| **Ignore Types** | Entity types never reported or replaced, listed by name (Bank Account, Date of Birth, …). A type a later release adds is redacted until you add it here; that is deliberate. |
| **Mapping Field** | Where Redact writes the token mapping. Default `tokens`. |
| **Mask Character** | The character Mask and Partial write. Default `*`. |
| **Output Field** | Where the result goes. Default `detections`, `redacted` or `restored`. |

## Redact, call an LLM, restore

A common workflow sends a ticket to an LLM without the customer's personal
data, then restores it in the answer:

1. **euRedact** Redact, Replacement **Reversible Token**: the ticket becomes
   `Customer PERSON_NAME_K7Q2a (IBAN BANK_ACCOUNT_M4X8) asks …`, and the item
   carries `tokens`.
2. Your **LLM** node answers using the tokens.
3. **euRedact** Restore, Text `{{ $json.output }}`, Tokens
   `{{ $('euRedact').item.json }}`: the answer with the real values back.

Restore puts back one name per person, the full name without titles, where
the LLM wrote or changed the sentence: it cannot know which form of a name
(`PERSON_NAME_K7Q2a`, `…b`) fits a sentence of its own. A sentence the
redacted text has word for word gets every value back exactly as it was. In
Cloud mode, Redact writes `people` beside `tokens`: each person's name as the
service decided it. Given only the mapping, Restore puts every form back
exactly, wherever it stands.

The mapping and `people` hold the original values. They stay in your
workflow's data, so treat them like the original text.

## Credentials

Cloud mode and **Same Token in Every Item** use a **euRedact API**
credential:

| Field | Description |
|---|---|
| **API Key** | Your euRedact API key, for cloud mode. Create one in the euRedact console. |
| **Token Key** | Optional. A secret of at least 16 characters for Same Token in Every Item. Whoever holds it can test a guessed value against the tokens. |
| **Base URL** | `https://api.euredact.dev`. Change it only for a self-hosted gateway; it must be `https://`. |

n8n stores the credential encrypted on your instance and adds the key to each
request itself. Local rules need no credential.

## Safety notes in the node

- **Detect** shows a notice: its output lists each value found, in clear, so
  it must not be passed on to a model or an agent.
- **Restore** shows a notice: an AI agent given Restore as a tool could
  un-mask the data. Give agents Redact only.
- Restore has no credential field; it never calls the service.

## Items, limits and errors

- **Items.** Every input item is processed in order, and each output item is
  paired to its input. With **Continue On Fail**, a failed item gets an
  `error` field and the rest carry on.
- **Rate limits.** Cloud requests are retried on rate limits and server
  errors, up to three times, and honour `Retry-After`. A daily quota that runs
  out stops the item at once.
- **Messages.** A refusal says what happened and what to do, as n8n's own
  nodes do: "The euRedact API key was not accepted [item 0]", with "Check the
  'API Key' in the euRedact credential…" below it. The same goes for a used-up
  quota, no credit, a text too long for one request, an empty 'Tokens' field,
  and cloud mode without exactly one country. A document that takes longer than the
  service's synchronous window is polled until it is done.
- **What leaves your instance.** In cloud mode, the request carries the text
  the local rules left, with every value they found already replaced by its
  type, and the country. It also carries the headers
  `X-Euredact-Client: n8n/<node version>` and
  `X-Euredact-SDK: euredact-js/<core version>`. In local mode nothing is sent.

## Compatibility

Tested with `n8n-workflow` 3.4. Requires Node.js 18 or later, which every
current n8n release meets.

## Development

The node lives in the euRedact rules-engine repository, under
`integrations/n8n`, and bundles the core from `euredact-ts/src` at build time:

```bash
npm install
npm run typecheck
npm test        # builds dist/ and runs the node against a scripted service
npm run scan    # n8n's community-package scanner on this directory
npm run e2e     # the node in a real n8n (Docker), against a local fake gateway
```

`npm run e2e` installs the packed node into a throwaway n8n home the way n8n
installs a community package, and runs four workflows with `n8n execute` in
n8n's Docker image (`--image` to pick another version):
- Redact with tokens, an LLM step and Restore;
- Detect, then partial masking;
- cloud with the same token in every item;
- a wrong API key under continue on error.

It then starts n8n as a server and has it test both credentials, as the
editor's Test button does. It asserts the output, and what the fake gateway received: masked text only,
the key from the credential, and the `X-Euredact-Client` header. Nothing
leaves the machine.

## Licence

MIT. See [LICENSE](LICENSE), which also carries the notice for the bundled
BIC data.
