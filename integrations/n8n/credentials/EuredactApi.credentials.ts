import type {
	IAuthenticateGeneric,
	Icon,
	ICredentialTestRequest,
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

export class EuredactApi implements ICredentialType {
	name = 'euredactApi';

	displayName = 'euRedact API';

	icon: Icon = { light: 'file:../nodes/Euredact/euredact.svg', dark: 'file:../nodes/Euredact/euredact.dark.svg' };

	documentationUrl = 'https://github.com/euredact/euredact/tree/main/integrations/n8n#credentials';

	properties: INodeProperties[] = [
		{
			displayName: 'API Key',
			name: 'apiKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			description: 'Your euRedact API key, for cloud mode. Create one in the euRedact console.',
		},
		{
			displayName: 'Token Key',
			name: 'tokenKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			description:
				'Optional. A secret of at least 16 characters that makes Redact give one value the same token in every item and execution (Same Token in Every Item). Whoever holds it can test a guessed value against the tokens, so keep it secret.',
		},
		{
			displayName: 'Base URL',
			name: 'baseUrl',
			type: 'string',
			default: '',
			placeholder: 'https://api.euredact.dev',
			description:
				'Leave empty for euRedact Cloud. Set it only for a gateway of your own (https://, assumed when left out).',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			headers: {
				Authorization: '=Bearer {{$credentials.apiKey}}',
			},
		},
	};

	test: ICredentialTestRequest = {
		request: {
			// Empty means euRedact Cloud and no scheme means https://, as in the
			// node (transport.ts).
			baseURL:
				'={{ ($credentials.baseUrl || "https://api.euredact.dev").replace(/\\/+$/, "").replace(/^(?![a-z][a-z0-9+.-]*:\\/\\/)/i, "https://") }}',
			url: '/v1/account',
			method: 'GET',
		},
	};
}
