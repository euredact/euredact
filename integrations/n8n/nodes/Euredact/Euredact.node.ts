import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	JsonObject,
} from 'n8n-workflow';
import { NodeApiError, NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';

import { CloudError, EuRedact, type Person } from './core';
import {
	CLOUD_ONLY_TYPES,
	COUNTRY_OPTIONS,
	SPECIAL_CATEGORY_TYPES,
	countryCodes,
	explainCloudError,
	typeName,
} from './labels';
import {
	type Mode,
	type Replacement,
	ENTITY_TYPES,
	countriesJson,
	detect,
	detectionJson,
	reviewJson,
	parseList,
	parseTokens,
	redact,
	restoreText,
} from './operations';
import { CREDENTIAL, N8nTransport } from './transport';

interface Options {
	outputField?: string;
	mappingField?: string;
	excludeTypes?: string[];
	allowlist?: string;
	detectDates?: boolean;
	maskChar?: string;
	groupNames?: boolean;
	countries?: string[] | string;
}

/** Every entity type, by readable name, with its code beneath. */
const TYPE_OPTIONS = ENTITY_TYPES.map((t) => ({ name: typeName(t), value: t, description: t })).sort((a, b) =>
	a.name.localeCompare(b.name),
);

const DEFAULT_FIELD: Record<string, string> = {
	check: 'personalData',
	detect: 'detections',
	redact: 'redacted',
	restore: 'restored',
};

/**
 * The types Check and Detect count, or null for all. Special categories and a
 * selection of cloud-only types cannot be found by the local rules, and
 * would send every item to 'Not Found', so local mode refuses them.
 */
function typesToConsider(ctx: IExecuteFunctions, itemIndex: number, mode: Mode): Set<string> | null {
	const lookFor = ctx.getNodeParameter('lookFor', itemIndex, 'all') as string;
	if (lookFor === 'all') return null;
	const types =
		lookFor === 'special'
			? SPECIAL_CATEGORY_TYPES
			: (ctx.getNodeParameter('types', itemIndex, []) as string[]);
	if (types.length === 0) {
		throw new NodeOperationError(ctx.getNode(), "'Types' is empty", {
			itemIndex,
			description: "Pick at least one type, or set 'Look For' to 'All Personal Data'.",
		});
	}
	if (mode === 'rules' && types.every((t) => CLOUD_ONLY_TYPES.has(t))) {
		throw new NodeOperationError(ctx.getNode(), 'Local rules cannot find the selected types', {
			itemIndex,
			description:
				lookFor === 'special'
					? "Special categories are found only by the cloud tier. Set 'Mode' to 'Cloud'."
					: `${types.map(typeName).join(', ')} are found only by the cloud tier. Set 'Mode' to 'Cloud', or pick types with a shape, such as IBAN or national ID numbers.`,
		});
	}
	return new Set(types);
}

/** The token mapping, and who the person tokens are by name, for Restore (rules-engine#248). */
function writeTokens(json: IDataObject, tokens: Record<string, string>, people: Person[] | undefined, options: Options): void {
	json[options.mappingField || 'tokens'] = tokens;
	if (people) json.people = people.map((p) => ({ ...p }));
}

/** The output item, keeping the input item's binary data (a file, an attachment). */
function withBinary(out: INodeExecutionData, input: INodeExecutionData): INodeExecutionData {
	return input.binary ? { ...out, binary: input.binary } : out;
}

export class Euredact implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'euRedact',
		name: 'euredact',
		icon: { light: 'file:euredact.svg', dark: 'file:euredact.dark.svg' },
		group: ['transform'],
		version: 1,
		// The node's Docs link. n8n takes it from here first, then from the
		// codex, and for a community node without either opens its npm page
		// (rules-engine#305).
		documentationUrl: 'https://euredact.dev/docs/n8n',
		// "Redact · Cloud" under the node on the canvas, not the raw value.
		subtitle:
			'={{ ({ check: "Check", detect: "Detect", redact: "Redact", restore: "Restore" })[$parameter["operation"]] + ($parameter["operation"] === "restore" ? "" : $parameter["mode"] === "cloud" ? " · Cloud" : " · Local rules") }}',
		description:
			'Check, detect, redact and restore personal data (PII) in text. Rules run on this n8n instance; the cloud tier also finds names and other free-text PII.',
		defaults: {
			name: 'euRedact',
		},
		usableAsTool: true,
		inputs: [NodeConnectionTypes.Main],
		// Check routes items to two outputs, as n8n's If and Guardrails nodes do:
		// matches first. Every other operation has the one.
		outputs: `={{ $parameter["operation"] === "check" ? [{ type: "${NodeConnectionTypes.Main}", displayName: "Found" }, { type: "${NodeConnectionTypes.Main}", displayName: "Not Found" }] : [{ type: "${NodeConnectionTypes.Main}" }] }}`,
		// One credential, optional: cloud mode needs its API key and the same
		// token in every item its token key. It cannot be shown only where it is
		// used: n8n's display rules cannot say "or", n8n's scanner accepts a
		// credential listed twice only when both entries depend on one field, and
		// the editor then takes that field for an authentication switch and drops
		// it, with others, from the panel (checked in n8n 2.50.7). Restore never
		// uses it.
		credentials: [
			{
				name: CREDENTIAL,
				required: false,
				displayOptions: { hide: { operation: ['restore'] } },
			},
		],
		properties: [
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Check',
						value: 'check',
						description:
							"Route each item to the 'Found' or 'Not Found' output, with its text redacted beside the original",
						action: 'Check text for personal data',
					},
					{
						name: 'Detect',
						value: 'detect',
						description: 'List the personal data found in the text, without changing it',
						action: 'Detect personal data in text',
					},
					{
						name: 'Redact',
						value: 'redact',
						description: 'Replace the personal data in the text',
						action: 'Redact personal data in text',
					},
					{
						name: 'Restore',
						value: 'restore',
						description: 'Put the original values back in place of the tokens Redact wrote',
						action: 'Restore redacted values in text',
					},
				],
				default: 'redact',
			},
			{
				displayName: 'Text',
				name: 'text',
				type: 'string',
				typeOptions: { rows: 4 },
				default: '',
				required: true,
				placeholder: 'e.g. {{ $json.body }}',
				description: 'The text to process. Map it from the input item with an expression.',
			},
			{
				displayName:
					'The output lists each value found, in clear. Do not pass it on to a model or an agent.',
				name: 'detectNotice',
				type: 'notice',
				default: '',
				displayOptions: { show: { operation: ['detect'] } },
			},
			{
				displayName: 'Tokens',
				name: 'tokens',
				type: 'json',
				default: '={{ $json.tokens }}',
				required: true,
				placeholder: "e.g. {{ $('Redact').item.json }}",
				description:
					"The Redact step's whole output, or only its token mapping ('Replacement' set to 'Reversible Token'). With the whole output, a sentence the reply changed gets each person's full name; with the mapping, every value comes back exactly as it was. With steps in between, map it from the Redact node by its name.",
				displayOptions: { show: { operation: ['restore'] } },
			},
			{
				displayName:
					'Restore puts the original values back. Do not give this operation to an AI agent as a tool: the agent could un-mask the data.',
				name: 'restoreNotice',
				type: 'notice',
				default: '',
				displayOptions: { show: { operation: ['restore'] } },
			},
			{
				displayName: 'Mode',
				name: 'mode',
				type: 'options',
				options: [
					{
						name: 'Local Rules',
						value: 'rules',
						description: 'Runs on this n8n instance; nothing leaves it. Finds IBANs, IDs, phones, emails.',
					},
					{
						name: 'Cloud',
						value: 'cloud',
						description: 'Rules first, here; only what they leave goes to euRedact, which also finds names',
					},
				],
				default: 'rules',
				description:
					'Where detection runs: on this n8n instance only, or also with the euRedact cloud tier, which finds names and other free text',
				displayOptions: { show: { operation: ['check', 'detect', 'redact'] } },
			},
			{
				displayName: 'Look For',
				name: 'lookFor',
				type: 'options',
				options: [
					{
						name: 'All Personal Data',
						value: 'all',
						description: 'Every type euRedact finds',
					},
					{
						name: 'Special Categories (GDPR Art. 9 and 10)',
						value: 'special',
						description:
							'Health, biometric data, and sensitive attributes: origin, beliefs, politics, sexual orientation, union membership, criminal data',
					},
					{
						name: 'Selected Types',
						value: 'selected',
						description: 'Only the types you pick',
					},
				],
				default: 'all',
				required: true,
				description: 'Which personal data counts. Redact always replaces every type, except those under Ignore Types.',
				displayOptions: { show: { operation: ['check', 'detect'] } },
			},
			{
				displayName:
					'Only Cloud mode finds these. Criminal data (Art. 10) is part of the sensitive attributes, not a type of its own.',
				name: 'specialNotice',
				type: 'notice',
				default: '',
				displayOptions: { show: { operation: ['check', 'detect'], lookFor: ['special'] } },
			},
			{
				displayName: 'Types',
				name: 'types',
				type: 'multiOptions',
				options: TYPE_OPTIONS,
				default: [],
				required: true,
				description: 'The types that count; any other type found is left out of the result',
				displayOptions: { show: { operation: ['check', 'detect'], lookFor: ['selected'] } },
			},
			{
				displayName: 'Replacement',
				name: 'replacement',
				type: 'options',
				options: [
					{
						name: 'Label',
						value: 'label',
						description: 'The type in brackets: [EMAIL]',
					},
					{
						name: 'Mask',
						value: 'mask',
						description:
							'A card, account, phone or ID number masked in its own format; anything else as ***** or *****@***.**, whatever its length',
					},
					{
						name: 'Partial',
						value: 'partial',
						description:
							'As Mask, showing the last four of a card, account, phone or ID number: **** **** **** 7034',
					},
					{
						name: 'Reversible Token',
						value: 'token',
						description:
							'A token per value, EMAIL_K7Q2, and a mapping that a Restore step uses to put the values back',
					},
				],
				default: 'label',
				required: true,
				description: 'What Redact writes in place of each value. Check writes it too, from the same detection.',
				displayOptions: { show: { operation: ['check', 'redact'] } },
			},
			{
				displayName: 'Same Token in Every Item',
				name: 'stableTokens',
				type: 'boolean',
				default: false,
				required: true,
				description:
					'Whether one value gets the same token in every item and every execution, from the token key in the euRedact credential. Lets mappings from several items or chat turns be merged.',
				displayOptions: { show: { operation: ['check', 'redact'], replacement: ['token'] } },
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				options: [
					{
						displayName: 'Allowlist',
						name: 'allowlist',
						type: 'string',
						default: '',
						placeholder: 'e.g. Acme Ltd, info@acme.example',
						description: 'Comma-separated values never to redact, matched whole and case-insensitively',
						displayOptions: { show: { '/operation': ['check', 'detect', 'redact'] } },
					},
					{
						// An option, not a field of its own: n8n's linter wants every field
						// outside a collection required, and local rules need no country.
						displayName: 'Countries',
						name: 'countries',
						type: 'multiOptions',
						options: COUNTRY_OPTIONS,
						default: [],
						description:
							'The countries the text belongs to, at most 16. Optional: without any, the rules look for every country, and cloud mode sends the countries they inferred from the text.',
						displayOptions: { show: { '/operation': ['check', 'detect', 'redact'] } },
					},
					{
						displayName: 'Detect Dates of Birth',
						name: 'detectDates',
						type: 'boolean',
						default: false,
						description:
							'Whether dates are detected as dates of birth. Off by default: most dates in business text are not.',
						// Cloud mode's local pass always runs with dates on, the rules
						// output its model was trained against, so the option does
						// nothing there.
						displayOptions: { show: { '/operation': ['check', 'detect', 'redact'], '/mode': ['rules'] } },
					},
					{
						displayName: 'Group Name Forms',
						name: 'groupNames',
						type: 'boolean',
						default: true,
						description:
							"Whether, in cloud mode, the forms of one person's name share one token with a letter each (PERSON_NAME_K7Q2a, PERSON_NAME_K7Q2b). Off: one token per exact text.",
						displayOptions: { show: { '/operation': ['check', 'redact'], '/replacement': ['token'] } },
					},
					{
						displayName: 'Ignore Types',
						name: 'excludeTypes',
						type: 'multiOptions',
						options: TYPE_OPTIONS,
						default: [],
						description:
							'Entity types never reported or replaced. A type added in a later release is redacted until you add it here.',
						displayOptions: { show: { '/operation': ['check', 'detect', 'redact'] } },
					},
					{
						displayName: 'Mapping Field',
						name: 'mappingField',
						type: 'string',
						default: 'tokens',
						description: 'The field the token mapping is written to, for a later Restore step',
						displayOptions: { show: { '/operation': ['check', 'redact'], '/replacement': ['token'] } },
					},
					{
						displayName: 'Mask Character',
						name: 'maskChar',
						type: 'string',
						default: '*',
						description: 'The character Mask and Partial write',
						displayOptions: { show: { '/operation': ['check', 'redact'], '/replacement': ['mask', 'partial'] } },
					},
					{
						displayName: 'Output Field',
						name: 'outputField',
						type: 'string',
						default: '',
						placeholder: 'personalData, detections, redacted or restored',
						description:
							'The field the result is written to, beside the input fields. Empty: personalData, detections, redacted or restored, by operation.',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];
		// Check only: the items without personal data ('Not Found'). `out` then
		// holds those with ('Found').
		const clean: INodeExecutionData[] = [];
		const checking = this.getNodeParameter('operation', 0) === 'check';
		// As an AI Agent's tool ("…euredactTool", as n8n names the converted
		// node), the input item is the agent's own, with every field of the
		// steps before it, and the output is what the model reads. So the
		// output is the call's result only: no input field, no binary, no token
		// mapping, which would undo the redaction (rules-engine#273).
		const asTool = this.getNode().type.endsWith('Tool');
		// One SDK instance per mode and execution: its cache never outlives it,
		// and an expression can give items different modes.
		const engines: Partial<Record<Mode, EuRedact>> = {};
		let credentials: IDataObject | null = null;

		const loadCredentials = async (itemIndex: number, why: string): Promise<IDataObject> => {
			if (credentials) return credentials;
			try {
				credentials = (await this.getCredentials(CREDENTIAL, itemIndex)) as IDataObject;
			} catch {
				throw new NodeOperationError(this.getNode(), `${why} needs a euRedact credential`, {
					itemIndex,
					description:
						"Select or create a 'euRedact API' credential on this node. Local Rules mode without 'Same Token in Every Item' needs none.",
				});
			}
			return credentials;
		};

		for (let i = 0; i < items.length; i++) {
			try {
				const operation = this.getNodeParameter('operation', i) as string;
				const text = this.getNodeParameter('text', i) as string;
				const options = this.getNodeParameter('options', i, {}) as Options;
				if (text === undefined || text === null) {
					throw new NodeOperationError(this.getNode(), "'Text' is empty", {
						itemIndex: i,
						description:
							"The 'Text' expression gives nothing for this item: check that the field it reads exists, e.g. {{ $json.body.text }} for a webhook.",
					});
				}
				if (typeof text !== 'string') {
					throw new NodeOperationError(this.getNode(), 'Text must be a string', { itemIndex: i });
				}
				const field = options.outputField || DEFAULT_FIELD[operation];
				const json: IDataObject = asTool ? {} : { ...items[i].json };
				const output = (item: INodeExecutionData) => (asTool ? item : withBinary(item, items[i]));

				if (operation === 'restore') {
					if (asTool) {
						throw new NodeOperationError(this.getNode(), 'Restore is not available as an AI agent tool', {
							itemIndex: i,
							description:
								'It puts the original values back, so the model would read them. Give the agent Redact, Check or Detect, and restore its answer in a Restore step after the agent.',
						});
					}
					const raw = this.getNodeParameter('tokens', i, null);
					if (raw === null || raw === undefined || raw === '') {
						throw new NodeOperationError(this.getNode(), "'Tokens' is empty", {
							itemIndex: i,
							description:
								"With steps between Redact and Restore, the mapping is no longer on the item. Map it from the Redact node, e.g. {{ $('Redact').item.json.tokens }}.",
						});
					}
					const tokens = parseTokens(raw);
					json[field] = restoreText(text, tokens);
					out.push(output({ json, pairedItem: { item: i } }));
					continue;
				}

				const mode = this.getNodeParameter('mode', i) as Mode;
				const countries = countryCodes(options.countries ?? []);
				// No country in cloud mode: the core sends the countries its local
				// pass inferred, flagged as inferred, or none for the service to
				// infer (rules-engine#281, #279).
				let sdk = engines[mode];
				if (sdk === undefined) {
					const transport =
						mode === 'cloud'
							? new N8nTransport(this, String((await loadCredentials(i, 'Cloud mode')).baseUrl ?? ''))
							: null;
					sdk = engines[mode] = new EuRedact({ cloudClient: transport });
				}
				const scan = {
					mode,
					countries,
					excludeTypes: options.excludeTypes ?? [],
					allowlist: parseList(options.allowlist ?? ''),
					detectDates: options.detectDates ?? false,
				};

				// Redact, and Check, which writes the redacted text from the same
				// detection: one request to the service, not two.
				const redactText = async () => {
					const replacement = this.getNodeParameter('replacement', i, 'label') as Replacement;
					const stable =
						replacement === 'token' && (this.getNodeParameter('stableTokens', i, false) as boolean);
					let tokenKey: string | null = null;
					if (stable) {
						tokenKey = String((await loadCredentials(i, 'Same Token in Every Item')).tokenKey ?? '');
						if (tokenKey.length === 0) {
							throw new NodeOperationError(this.getNode(), "'Same Token in Every Item' needs a token key", {
								itemIndex: i,
								description:
									"Add a 'Token Key' of at least 16 characters to the euRedact credential, or turn 'Same Token in Every Item' off.",
							});
						}
					}
					const result = await redact(sdk, text, {
						...scan,
						replacement,
						maskChar: options.maskChar ?? '',
						tokenKey,
						groupNames: options.groupNames ?? true,
					});
					return { result, tokens: replacement === 'token' ? result.tokens : null, people: result.people };
				};

				if (operation === 'check') {
					const wanted = typesToConsider(this, i, mode);
					const { result, tokens, people } = await redactText();
					const found = result.detections.filter((d) => wanted === null || wanted.has(String(d.entityType)));
					// What was found, never the values: the summary may go on to a
					// model. 'Look For' decides the branch; the redaction replaces
					// every type, as Redact does.
					json[field] = {
						found: found.length > 0,
						count: found.length,
						types: [...new Set(found.map((d) => String(d.entityType)))].sort(),
					};
					json.redacted = result.redactedText;
					if (countries.length === 0 && !asTool) json.inferredCountries = countriesJson(result);
					// Without the uncertain spans' values: this output may go on to a model.
					if (result.review) json.review = reviewJson(result.review, false);
					if (tokens && !asTool) writeTokens(json, tokens, people, options);
					// The agent reads the first output only: as a tool, every
					// item goes there, its summary saying what was found.
					(found.length > 0 || asTool ? out : clean).push(output({ json, pairedItem: { item: i } }));
					continue;
				}
				if (operation === 'detect') {
					const wanted = typesToConsider(this, i, mode);
					const result = await detect(sdk, text, scan);
					json[field] = result.detections
						.filter((d) => wanted === null || wanted.has(String(d.entityType)))
						.map(detectionJson);
					if (countries.length === 0 && !asTool) json.inferredCountries = countriesJson(result);
					// Detect lists values in clear already, so the uncertain spans keep theirs.
					if (result.review) json.review = reviewJson(result.review, true);
				} else {
					const { result, tokens, people } = await redactText();
					json[field] = result.redactedText;
					if (countries.length === 0 && !asTool) json.inferredCountries = countriesJson(result);
					// Without the uncertain spans' values: the redacted text goes on to models.
					if (result.review) json.review = reviewJson(result.review, false);
					if (tokens && !asTool) writeTokens(json, tokens, people, options);
				}
				out.push(output({ json, pairedItem: { item: i } }));
			} catch (error) {
				const explained = error instanceof CloudError ? explainCloudError(error) : null;
				if (this.continueOnFail()) {
					out.push({
						json: { error: explained?.message ?? (error as Error).message },
						pairedItem: { item: i },
					});
					continue;
				}
				if (error instanceof NodeOperationError || error instanceof NodeApiError) {
					throw new NodeOperationError(this.getNode(), error.message, {
						itemIndex: i,
						description: error.description ?? undefined,
					});
				}
				if (error instanceof CloudError && explained) {
					throw new NodeApiError(this.getNode(), { message: error.message } as JsonObject, {
						itemIndex: i,
						message: explained.message,
						description: explained.description,
						httpCode: error.status === undefined ? undefined : String(error.status),
					});
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
			}
		}
		// A Check that could not run sends its item to 'Found' (with the
		// message), never to 'Not Found': unchecked is not clean.
		return checking ? [out, clean] : [out];
	}
}
