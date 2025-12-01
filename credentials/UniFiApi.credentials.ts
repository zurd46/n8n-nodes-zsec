import type {
	ICredentialType,
	INodeProperties,
} from 'n8n-workflow';

export class UniFiApi implements ICredentialType {
	name = 'uniFiApi';
	displayName = 'UniFi API';
	documentationUrl = 'https://ubntwiki.com/products/software/unifi-controller/api';
	properties: INodeProperties[] = [
		{
			displayName: 'Controller URL',
			name: 'controllerUrl',
			type: 'string',
			default: 'https://192.168.1.104',
			placeholder: 'https://192.168.1.104',
			required: true,
			description: 'Base URL for the UniFi Controller (protocol + host[:port]). Do not include trailing slash.',
		},
		{
			displayName: 'Username',
			name: 'username',
			type: 'string',
			default: '',
			required: true,
			description: 'UniFi Controller username (e.g., email address)',
		},
		{
			displayName: 'Password',
			name: 'password',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			required: true,
			description: 'UniFi Controller password',
		},
		{
			displayName: 'Ignore SSL Issues',
			name: 'ignoreSslIssues',
			type: 'boolean',
			default: true,
			description: 'Whether to ignore SSL certificate validation (useful for self-signed certificates)',
		},
	];

	// UniFi uses cookie-based auth - the node handles authentication manually
	// No credential test here because UniFi's cookie-based auth doesn't work well with n8n's test mechanism
}
