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
| **Check** | Routes each item to the **Found** or **Not Found** output, and redacts its text from the same detection. | `personalData`: `{ found, count, types }`, the types found and never the values; `redacted`, the text as Redact writes it; with reversible tokens also `tokens`; in Cloud mode `review`; without Countries `inferredCountries` |
| **Detect** | Lists the personal data in the text, without changing it. | `detections`: an array of `{ type, text, start, end, source, rule, confidence, score }`; in Cloud mode `review`; without Countries `inferredCountries` |
| **Redact** | Replaces the personal data in the text. | `redacted`: the text; with reversible tokens also `tokens`, the mapping; in Cloud mode `review`; without Countries `inferredCountries` |
| **Restore** | Puts the original values back in place of the tokens a Redact step wrote. | `restored`: the text |

Each output item keeps the input item's fields and adds the result. The
**Output Field** option renames the field. A failed item under Continue On
Fail is the exception: it is `{ error }` alone (see *Items, limits and
errors*).

Without **Countries**, Check, Detect and Redact also write `inferredCountries`:
the countries the text appears to belong to, strongest first, as
`[{ "country": "BE", "score": 0.874 }]`. The local rules infer them from
identifiers in the text, such as an IBAN or a national ID number. In Cloud
mode, when the text has none, the service infers them from the rest. An empty
list means neither found anything to go on.

### Parameters

| Parameter | Operations | Description |
|---|---|---|
| **Text** | all | The text to process, usually an expression such as `{{ $json.body }}`. An expression that gives nothing for an item, because the field it reads is missing, stops that item with "'Text' is empty". |
| **Mode** | Check, Detect, Redact | **Local Rules** (default) or **Cloud**. Cloud needs a euRedact credential. |
| **Look For** | Check, Detect | What counts: **All Personal Data** (default); **Special Categories (GDPR Art. 9 and 10)**, meaning health data, biometric references and sensitive attributes such as origin, beliefs, politics, sexual orientation, union membership and criminal data; or **Selected Types**. Redact always replaces every type, except those under Ignore Types. |
| **Types** | Check, Detect | With Selected Types: the types that count. |
| **Replacement** | Check, Redact | **Label** `[EMAIL]`, **Mask** (a card, account, phone or ID number in its own format, `**** **** **** ****`; anything else as `*****`, an e-mail address as `*****@***.**`, whatever its length), **Partial** (as Mask, showing the last four of a card, account, phone or ID number: `**** **** **** 7034`), or **Reversible Token** `EMAIL_K7Q2` with a mapping for Restore. |
| **Same Token in Every Item** | Redact, tokens | Derives each token from the credential's token key. One value then gets the same token in every item and every execution, so mappings from several items or chat turns can be merged. |
| **Tokens** | Restore | The Redact step's whole output, `{{ $('Redact').item.json }}` by the Redact node's name, or only its mapping, `{{ $('Redact').item.json.tokens }}`. With the whole output, a sentence the reply changed gets each person's full name; with the mapping, every value comes back exactly. Default `{{ $json.tokens }}`. |

Options:

| Option | Description |
|---|---|
| **Allowlist** | Comma-separated values never to redact, such as your own company name. |
| **Countries** | The countries the text belongs to, picked from the 31 the rules cover (an expression may give codes: `NL, BE`; `GB` and `GR` are read as `UK` and `EL`). Optional, at most 16. Local rules: improves ranking. Cloud mode: without any, the node sends the countries the local rules inferred from the text, marked as inferred, or none if the text shows none, for the service to infer. Either way the result's `inferredCountries` says which. |
| **Detect Dates of Birth** | Local rules only. Off by default: most dates in business text are not birth dates. Cloud mode always masks the dates the rules can place before sending, as its model was trained on. |
| **Group Name Forms** | Cloud and tokens only. The forms of one person's name share one token with a letter each (`PERSON_NAME_K7Q2a`, `PERSON_NAME_K7Q2b`). Turn it off for one token per exact text. |
| **Ignore Types** | Entity types never reported or replaced, listed by name (Bank Account, Date of Birth, …). A type a later release adds is redacted until you add it here; that is deliberate. |
| **Mapping Field** | Where Redact writes the token mapping. Default `tokens`. |
| **Mask Character** | The character Mask and Partial write. Default `*`. |
| **Output Field** | Where the result goes. Default `personalData` (Check), `detections`, `redacted` or `restored`. Check writes its redacted text to `redacted` whatever this says. |

## Check: route items by what they contain

Check sends each item to one of two outputs, **Found** or **Not Found**. It
adds two fields:

- `personalData`: the count and the types found, never the values.
- `redacted`: the text with its personal data replaced, under the same
  Replacement settings as Redact.

Both come from one detection, one request to the service in cloud mode, so a
Redact step after Check is not needed. Either branch may go on to a model:
neither field holds a value, except the `tokens` mapping when Replacement is
Reversible Token. **Look For** decides the branch; the redaction replaces
every type, except those under Ignore Types, as Redact does. For example:

- Send tickets with personal data to an agent queue, using their `redacted`
  text, and the rest straight on.
- With **Look For** set to **Special Categories (GDPR Art. 9 and 10)**, flag
  documents holding health, biometric or other sensitive data for a stricter
  path, such as human review, a separate store or a shorter retention.

Things to know:

- **Special categories need Cloud mode.** Health data, biometric references
  and sensitive attributes have no shape for rules to match, so only the cloud
  tier finds them. In Local Rules mode the node refuses them rather than
  sending every item to Not Found. The same goes for Selected Types made up
  only of such types (person names, addresses, organisations and the like).
- **Article 10 cannot be told apart from Article 9.** Criminal data
  (convictions, charges, suspect status) is part of the sensitive attributes,
  not a type of its own. A label of its own would disclose the conviction it
  hides.
- **An item that cannot be checked goes to Found.** With Continue On Fail, an
  item the check could not run on (for example, the service refused the key)
  goes to Found with its `error`, never to Not Found: unchecked is not clean.

## Review: the service's confidence

In Cloud mode the service says how sure it is, so a workflow can send the
uncertain documents to a person. Check, Detect and Redact write `review`:

| Field | Meaning |
|---|---|
| `score` | The calibrated probability, 0 to 1, that the document still holds a value the model did not redact. `null` if the service sent none. |
| `recommended` | Whether your Workspace's review setting marks this document for review. Always `false` unless review is turned on for the Workspace (it is off by default). |
| `basis` | Which rule decided `recommended`: `off`, `threshold`, `budget` or `warming_up`. |
| `flags` | The kinds of data redacted: `health`, `special_category`, `biometric`, `identifiers`, `financial`. They cover everything redacted, including the identifiers the local rules masked before the call. A missing flag means nothing of that kind was redacted, not that none is there. |
| `uncertain` | The spans the model labelled low confidence: `{ type, start, end, score }`. Only Detect adds their `text`. Check and Redact leave the values out, because their output may go on to a model. |

Detect also gives each detection its `confidence` label (`high`, `medium` or
`low`), and for a model span the service's `score`. A rules detection has no
score.

For example, an **If** node on `{{ $json.review.recommended }}` (or on
`{{ $json.review.score }}` above your own threshold) after Redact sends the
uncertain documents to a review queue and the rest straight on. In Local Rules
mode, and when the service sends no review, there is no `review` field.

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
Cloud mode, Redact and Check write `people` beside `tokens`: each person's name as the
service decided it. Given only the mapping, Restore puts every form back
exactly, wherever it stands.

Tokens are found in any case, so `person_name_k7q2a` is restored too. A
person's token with a letter the mapping doesn't have, such as
`PERSON_NAME_K7Q2z`, gets the person's full name.

Tokens hide a person's gender as well as their name, so an LLM has to guess
salutations ("Herr" or "Frau", "Mr" or "Ms") and pronouns. To avoid wrong
guesses, ask for gender-neutral replies in the prompt, such as "Dear …" or
"Hello …" with the full name.

The mapping and `people` hold the original values. They stay in your
workflow's data, so treat them like the original text.

## Credentials

Cloud mode and **Same Token in Every Item** use a **euRedact API**
credential:

| Field | Description |
|---|---|
| **API Key** | Your euRedact API key, for cloud mode. Create one in the euRedact console. |
| **Token Key** | Optional. A secret of at least 16 characters for Same Token in Every Item. Whoever holds it can test a guessed value against the tokens. |
| **Base URL** | Leave it empty for euRedact Cloud (`https://api.euredact.dev`). Set it only for a gateway of your own, such as `https://gw.example.com/euredact`; it must be `https://`, or `http://` to localhost only. Without a scheme, `https://` is assumed: `gw.example.com` means `https://gw.example.com`. Every request goes there, the credential test included, and the node never follows a job to another host. |

n8n stores the credential encrypted on your instance and adds the key to each
request itself. Local rules need no credential.

## Safety notes in the node

- **Detect** shows a notice: its output lists each value found, in clear, so
  it must not be passed on to a model or an agent.
- **Restore** shows a notice: an AI agent given Restore as a tool could
  un-mask the data. As a tool, Restore refuses to run.
- Restore has no credential field; it never calls the service.

## As an AI Agent tool

Attached to an AI Agent's **Tool** input, the node returns only the call's own
result, because that output is what the agent sends the model:

| Operation | The model receives |
|---|---|
| **Check** | `personalData` and `redacted`, and in Cloud mode `review` without values. Both found and not found come back as the tool's answer; there is no routing. |
| **Detect** | `detections`, and in Cloud mode `review`. These are values from the text the model passed in. |
| **Redact** | `redacted`, and in Cloud mode `review` without values. With Reversible Token, the tokens, but never `tokens` or `people`: the mapping would undo the redaction. With Same Token in Every Item, a Restore step after the agent can still restore the reply with a mapping from a Redact step on the canvas. |
| **Restore** | Nothing. It refuses, as an error the agent sees. Restore the agent's answer in a Restore step after the agent. |

The item entering the agent, with the fields of every step before it such as
an earlier Redact's mapping or Restore's `restored`, is not passed through, and
neither is binary data. On the canvas the node behaves as described above.

Redact before the agent, not only through its tool. The agent's model reads
its own input, the prompt and anything another tool fetches, before it decides
to call euRedact. It also decides what to send the tool. In a live test, a
model called the Check tool before it had fetched the ticket it was asked to
check, with text it had made up. Put a Redact step in front of the AI Agent so
the model never sees the personal data, and use the tool for text the agent
produces itself.

## Items, limits and errors

- **Items.** Every input item is processed in order, and each output item is
  paired to its input. With **Continue On Fail**, a failed item is output as
  `{ error }` alone, without the input item's fields or binary data, and the
  rest carry on.
- **Rate limits.** Cloud requests are retried on rate limits and server
  errors, up to three times, and honour `Retry-After`. A daily quota that runs
  out stops the item at once.
- **Messages.** A refusal says what happened and what to do, as n8n's own
  nodes do: "The euRedact API key was not accepted [item 0]", with "Check the
  'API Key' in the euRedact credential…" below it. The same goes for a used-up
  quota, no credit, a text too long for one request, an empty 'Text' or 'Tokens' field,
  and a service that still needs a country for a text that shows none. A document that takes longer than the
  service's synchronous window is polled until it is done.
- **What leaves your instance.** In cloud mode, the request carries the text
  the local rules left, with every value they found already replaced by its
  type, and the country or countries: the ones you gave, or those the local
  rules inferred from the original text with `"countries_inferred": true`, or
  none if the text shows none. It also carries the headers
  `X-Euredact-Client: n8n/<node version>` and
  `X-Euredact-SDK: euredact-js/<core version>`. In local mode nothing is sent.

## Compatibility

In n8n 2.x, a workflow another one calls by ID (**Execute Workflow**) and an
error workflow run only once they are published. A sub-workflow or error
workflow with euRedact in it that is saved but not published does not run.

Tested with `n8n-workflow` 3.4. Requires Node.js 18 or later, which every
current n8n release meets.

## Development

This repository, github.com/euredact/n8n-nodes-euredact, is where the node is
published from: a tag `vX.Y.Z` runs `.github/workflows/publish.yml`. The node is
developed in the euRedact monorepo, under `integrations/n8n`, and exported here
by its `scripts/export.sh`. A release is a tag `n8n-vX.Y.Z` in the monorepo:
its workflow `n8n-release.yml` exports the node here, pushes `main` and the tag
`vX.Y.Z`, and that tag publishes it. At build time it compiles in the euRedact core from
`vendor/euredact-ts/src`: the files the node uses, copied from the monorepo
(see `vendor/README.md`).

```bash
npm ci
npm run typecheck
npm test        # builds dist/ and runs every unit suite on it (below)
npm run scan    # n8n's community-package scanner on this directory
npm run lint    # n8n's linter (or n8n's own: npx @n8n/node-cli@latest lint)
npm run e2e     # the node in a real n8n (Docker), against a local fake gateway
```

`@n8n/node-cli`, which `npm run lint` and n8n's `eslint.config.mjs` need, is a
devDependency of this repository only. The export adds it, so the monorepo,
where it is left out at 680 MB an install, has to install it first:
`npm install --no-save @n8n/node-cli@1.6.3`.

`npm test` runs, on the built bundle:

- **`conformance.test.mjs`:** every shared conformance vector the node can
  express, through Detect and Redact; it skips only those that need custom
  patterns, allowed patterns or allowlisted domains, which the node has no
  field for, and prints the count. This shows the bundled
  core, with its build-time substitutes, gives the SDKs' results.
- **`transport.test.mjs`:** retries, polling, refusals, malformed answers,
  base URLs, what each request carries, long documents sent in parts, and
  offsets past emoji.
- **`items.test.mjs`:** many items, empty and odd input, binary data, every
  option, Restore's input, and continue on fail.
- **`description.test.mjs`:** n8n-workflow's own helpers resolve outputs,
  parameters, issues and the credential for all 192 parameter combinations.
  It also checks the bundle's imports and globals.
- **`node.test.mjs`:** the operations end to end in a scripted n8n context.

`npm run e2e` installs the packed node into a throwaway n8n home the way n8n
installs a community package. It then runs workflows with `n8n execute` in
n8n's Docker images, 2.50.7 and 1.123.104 by default (`--image`, repeatable,
to pick others):
- Redact with tokens, an LLM step and Restore;
- Detect, then partial masking;
- cloud with the same token in every item;
- a wrong API key under continue on error;
- Check, local and for special categories;
- a hundred items;
- a long document sent in parts and regrouped;
- a job that answers late and is polled, a rate limit that is retried, and
  emoji.
- the matrix (`e2e/matrix.py`): Check, Detect, Redact and Restore in both
  modes and many configurations, with every replacement, mask character,
  Look For, ignored types, allowlist, dates, field names, the same token in
  every item and name grouping on and off. Each output is compared with the
  exact text computed from a reference Detect in the same workflow. Restore
  runs after Redact and after Check, behind steps that echo the tokens,
  reorder and repeat them, glue a letter to them, drop a person token's form
  letter, merge several items into one answer, and pass the mapping as a
  JSON string; plus another item's mapping, an empty one, and the settings
  the node must refuse. 87 checks per n8n version.

It then starts n8n as a server and has it test both credentials, as the
editor's Test button does. It asserts the output, and what the fake gateway received: masked text only,
the key from the credential, and the `X-Euredact-Client` header. Nothing
leaves the machine.

## Licence

MIT, including the euRedact core compiled into the package (published on its
own under Apache-2.0). See [LICENSE](LICENSE).

The core checks bank codes (BICs) against prefixes derived from the BIC/LEI
Mapping Table, published by GLEIF and developed by SWIFT. Its licence allows
any use, commercial included, provided every copy carries SWIFT's notice for
the version used. LICENSE and the top of the node's bundle carry that notice;
keep it if you copy either.
