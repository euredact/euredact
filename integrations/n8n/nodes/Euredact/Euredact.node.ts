import type {
	IDataObject,
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
	JsonObject,
} from 'n8n-workflow';
import { NodeApiError, NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';

import { CloudError, EuRedact } from './core';
import { COUNTRY_OPTIONS, countryCodes, explainCloudError, typeName } from './labels';
import {
	type Mode,
	type Replacement,
	ENTITY_TYPES,
	detect,
	detectionJson,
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
}

const DEFAULT_FIELD: Record<string, string> = {
	detect: 'detections',
	redact: 'redacted',
	restore: 'restored',
};

export class Euredact implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'euRedact',
		name: 'euredact',
		icon: { light: 'file:euredact.svg', dark: 'file:euredact.dark.svg' },
		group: ['transform'],
		version: 1,
		// "Redact · Cloud" under the node on the canvas, not the raw value.
		subtitle:
			'={{ ({ detect: "Detect", redact: "Redact", restore: "Restore" })[$parameter["operation"]] + ($parameter["operation"] === "restore" ? "" : $parameter["mode"] === "cloud" ? " · Cloud" : " · Local rules") }}',
		description:
			'Detect, redact and restore personal data (PII) in text. Rules run on this n8n instance; the cloud tier also finds names and other free-text PII.',
		defaults: {
			name: 'euRedact',
		},
		usableAsTool: true,
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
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
				displayOptions: { show: { operation: ['detect', 'redact'] } },
			},
			{
				displayName: 'Countries',
				name: 'countries',
				type: 'multiOptions',
				options: COUNTRY_OPTIONS,
				default: [],
				description:
					'The countries the text belongs to. Optional for local rules, where it improves ranking; cloud mode needs exactly one.',
				displayOptions: { show: { operation: ['detect', 'redact'] } },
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
						description: 'Every letter and digit masked, separators kept: ***@*******.**',
					},
					{
						name: 'Partial',
						value: 'partial',
						description: 'Masked, showing the last four of a long value: **** **** **** 7034',
					},
					{
						name: 'Reversible Token',
						value: 'token',
						description:
							'A token per value, EMAIL_K7Q2, and a mapping that a Restore step uses to put the values back',
					},
				],
				default: 'label',
				displayOptions: { show: { operation: ['redact'] } },
			},
			{
				displayName: 'Same Token in Every Item',
				name: 'stableTokens',
				type: 'boolean',
				default: false,
				description:
					'Whether one value gets the same token in every item and every execution, from the token key in the euRedact credential. Lets mappings from several items or chat turns be merged.',
				displayOptions: { show: { operation: ['redact'], replacement: ['token'] } },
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
						displayOptions: { show: { '/operation': ['detect', 'redact'] } },
					},
					{
						displayName: 'Detect Dates of Birth',
						name: 'detectDates',
						type: 'boolean',
						default: false,
						description:
							'Whether dates are detected as dates of birth. Off by default: most dates in business text are not.',
						displayOptions: { show: { '/operation': ['detect', 'redact'] } },
					},
					{
						displayName: 'Group Name Forms',
						name: 'groupNames',
						type: 'boolean',
						default: true,
						description:
							"Whether, in cloud mode, the forms of one person's name share one token with a letter each (PERSON_NAME_K7Q2a, PERSON_NAME_K7Q2b). Off: one token per exact text.",
						displayOptions: { show: { '/operation': ['redact'], '/replacement': ['token'] } },
					},
					{
						displayName: 'Ignore Types',
						name: 'excludeTypes',
						type: 'multiOptions',
						options: ENTITY_TYPES.map((t) => ({ name: typeName(t), value: t, description: t })).sort(
							(a, b) => a.name.localeCompare(b.name),
						),
						default: [],
						description:
							'Entity types never reported or replaced. A type added in a later release is redacted until you add it here.',
						displayOptions: { show: { '/operation': ['detect', 'redact'] } },
					},
					{
						displayName: 'Mapping Field',
						name: 'mappingField',
						type: 'string',
						default: 'tokens',
						description: 'The field the token mapping is written to, for a later Restore step',
						displayOptions: { show: { '/operation': ['redact'], '/replacement': ['token'] } },
					},
					{
						displayName: 'Mask Character',
						name: 'maskChar',
						type: 'string',
						default: '*',
						description: 'The character Mask and Partial write',
						displayOptions: { show: { '/operation': ['redact'], '/replacement': ['mask', 'partial'] } },
					},
					{
						displayName: 'Output Field',
						name: 'outputField',
						type: 'string',
						default: '',
						placeholder: 'detections, redacted or restored',
						description:
							'The field the result is written to, beside the input fields. Empty: detections, redacted or restored, by operation.',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		const out: INodeExecutionData[] = [];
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
				if (typeof text !== 'string') {
					throw new NodeOperationError(this.getNode(), 'Text must be a string', { itemIndex: i });
				}
				const field = options.outputField || DEFAULT_FIELD[operation];
				const json: IDataObject = { ...items[i].json };

				if (operation === 'restore') {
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
					out.push({ json, pairedItem: { item: i } });
					continue;
				}

				const mode = this.getNodeParameter('mode', i) as Mode;
				const countries = countryCodes(this.getNodeParameter('countries', i, []));
				if (mode === 'cloud' && countries.length !== 1) {
					throw new NodeOperationError(this.getNode(), "Cloud mode needs exactly one of 'Countries'", {
						itemIndex: i,
						description:
							'Select the one country the text belongs to. The cloud model reads one country at a time; local rules accept several, or none.',
					});
				}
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

				if (operation === 'detect') {
					const result = await detect(sdk, text, scan);
					json[field] = result.detections.map(detectionJson);
				} else {
					const replacement = this.getNodeParameter('replacement', i) as Replacement;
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
					json[field] = result.redactedText;
					if (replacement === 'token') {
						json[options.mappingField || 'tokens'] = result.tokens;
						// Who the person tokens are, by name, for Restore (rules-engine#248).
						if (result.people) json.people = result.people.map((p) => ({ ...p }));
					}
				}
				out.push({ json, pairedItem: { item: i } });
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
		return [out];
	}
}
