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
		credentials: [
			{
				name: CREDENTIAL,
				required: false,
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
				displayName: 'Tokens',
				name: 'tokens',
				type: 'json',
				default: '={{ $json.tokens }}',
				required: true,
				description:
					'The token mapping a Redact step output with Replacement set to Reversible Token',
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
				type: 'string',
				default: '',
				placeholder: 'e.g. NL, BE',
				description:
					'Comma-separated ISO country codes the text belongs to. Optional for local rules (it improves ranking); cloud mode needs exactly one.',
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
							'Whether, in cloud mode, the forms of one person\'s name share one token with a letter each (PERSON_NAME_K7Q2a, PERSON_NAME_K7Q2b). Off: one token per exact text.',
						displayOptions: { show: { '/operation': ['redact'], '/replacement': ['token'] } },
					},
					{
						displayName: 'Ignore Types',
						name: 'excludeTypes',
						type: 'multiOptions',
						options: ENTITY_TYPES.map((t) => ({ name: t, value: t })),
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
		// One SDK instance per execution: its cache and labels never outlive it.
		let sdk: EuRedact | null = null;
		let credentials: IDataObject | null = null;

		const loadCredentials = async (itemIndex: number, why: string): Promise<IDataObject> => {
			if (credentials) return credentials;
			try {
				credentials = (await this.getCredentials(CREDENTIAL, itemIndex)) as IDataObject;
			} catch (error) {
				throw new NodeOperationError(this.getNode(), `${why} needs a euRedact credential`, {
					itemIndex,
					description: (error as Error).message,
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
					const tokens = parseTokens(this.getNodeParameter('tokens', i));
					json[field] = restoreText(text, tokens);
					out.push({ json, pairedItem: { item: i } });
					continue;
				}

				const mode = this.getNodeParameter('mode', i) as Mode;
				const countries = parseList(this.getNodeParameter('countries', i, '') as string, true);
				if (mode === 'cloud' && countries.length !== 1) {
					throw new NodeOperationError(this.getNode(), 'Cloud mode needs exactly one country, e.g. NL', {
						itemIndex: i,
					});
				}
				if (sdk === null) {
					const transport =
						mode === 'cloud'
							? new N8nTransport(this, String((await loadCredentials(i, 'Cloud mode')).baseUrl ?? ''))
							: null;
					sdk = new EuRedact({ cloudClient: transport });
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
							throw new NodeOperationError(
								this.getNode(),
								'Same Token in Every Item needs a token key in the euRedact credential',
								{ itemIndex: i },
							);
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
					if (replacement === 'token') json[options.mappingField || 'tokens'] = result.tokens;
				}
				out.push({ json, pairedItem: { item: i } });
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { error: (error as Error).message }, pairedItem: { item: i } });
					continue;
				}
				if (error instanceof NodeOperationError || error instanceof NodeApiError) {
					throw new NodeOperationError(this.getNode(), error, { itemIndex: i });
				}
				if (error instanceof CloudError) {
					throw new NodeApiError(this.getNode(), { message: error.message } as JsonObject, {
						itemIndex: i,
						message: error.message,
						httpCode: error.status === undefined ? undefined : String(error.status),
					});
				}
				throw new NodeOperationError(this.getNode(), error as Error, { itemIndex: i });
			}
		}
		return [out];
	}
}
