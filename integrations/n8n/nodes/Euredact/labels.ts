import type { INodePropertyOptions } from 'n8n-workflow';

import {
	CloudError,
	InferenceFailedError,
	InsufficientCreditsError,
	QuotaExceededError,
	RateLimitedError,
	TooLargeError,
} from './core';

/** The countries the rules cover, by the codes the engine uses (UK, EL). */
const COUNTRIES: Record<string, string> = {
	AT: 'Austria',
	BE: 'Belgium',
	BG: 'Bulgaria',
	CH: 'Switzerland',
	CY: 'Cyprus',
	CZ: 'Czechia',
	DE: 'Germany',
	DK: 'Denmark',
	EE: 'Estonia',
	EL: 'Greece',
	ES: 'Spain',
	FI: 'Finland',
	FR: 'France',
	HR: 'Croatia',
	HU: 'Hungary',
	IE: 'Ireland',
	IS: 'Iceland',
	IT: 'Italy',
	LT: 'Lithuania',
	LU: 'Luxembourg',
	LV: 'Latvia',
	MT: 'Malta',
	NL: 'Netherlands',
	NO: 'Norway',
	PL: 'Poland',
	PT: 'Portugal',
	RO: 'Romania',
	SE: 'Sweden',
	SI: 'Slovenia',
	SK: 'Slovakia',
	UK: 'United Kingdom',
};

/** Country options, by name, each with its code: "Greece (EL)". */
export const COUNTRY_OPTIONS: INodePropertyOptions[] = Object.entries(COUNTRIES)
	.map(([code, name]) => ({ name: `${name} (${code})`, value: code }))
	.sort((a, b) => a.name.localeCompare(b.name));

/** Codes people type that the engine knows by another one. */
const COUNTRY_ALIASES: Record<string, string> = { GB: 'UK', GR: 'EL' };

/** The countries as the engine wants them, from the list or an expression ("NL, be", ["GB"]). */
export function countryCodes(value: unknown): string[] {
	const parts = Array.isArray(value) ? value.map(String) : String(value ?? '').split(',');
	return parts
		.map((part) => part.trim().toUpperCase())
		.filter((part) => part !== '')
		.map((code) => COUNTRY_ALIASES[code] ?? code);
}

const ACRONYMS: Record<string, string> = {
	BIC: 'BIC',
	DOB: 'Date of Birth',
	GPS: 'GPS',
	IMEI: 'IMEI',
	IP: 'IP',
	IPV6: 'IPv6',
	MAC: 'MAC',
	UUID: 'UUID',
	VAT: 'VAT Number',
	VIN: 'VIN',
	ID: 'ID',
	SSN: 'SSN',
	URL: 'URL',
	DRIVERS: "Driver's",
};

/** Words written out or kept small in a title. */
const WORDS: Record<string, string> = { REF: 'Reference', NR: 'Number', OF: 'of', AND: 'and' };

/** "BANK_ACCOUNT" -> "Bank Account", "IPV6_ADDRESS" -> "IPv6 Address". */
export function typeName(type: string): string {
	return type
		.split('_')
		.map((word, i) => {
			if (ACRONYMS[word]) return ACRONYMS[word];
			const written = WORDS[word];
			if (written) return i > 0 ? written : written.charAt(0).toUpperCase() + written.slice(1);
			return word.charAt(0) + word.slice(1).toLowerCase();
		})
		.join(' ');
}

/** What a refusal from the service means for the user, and what to do about it. */
export function explainCloudError(error: CloudError): { message: string; description: string } {
	if (error instanceof InferenceFailedError) {
		return {
			message: 'euRedact could not process this text',
			description: `${error.message}. Run the workflow again; if it keeps happening, report the job ID to euRedact support.`,
		};
	}
	if (error instanceof RateLimitedError) {
		return {
			message: 'The euRedact service is rate limiting this workflow',
			description:
				'The request was retried three times. Send fewer items at once, or add a Wait node before this one.',
		};
	}
	if (error instanceof QuotaExceededError) {
		return {
			message: "The euRedact account's daily quota is used up",
			description: 'It resets tomorrow. A paid plan raises the quota; see the euRedact console.',
		};
	}
	if (error instanceof InsufficientCreditsError) {
		return {
			message: 'The euRedact account has no credit left',
			description: 'Top up or change plan in the euRedact console, then run the workflow again.',
		};
	}
	if (error instanceof TooLargeError) {
		return {
			message: "The 'Text' is too long for one euRedact request",
			description: 'Split the text into smaller items, for example one page or one message each.',
		};
	}
	if (error.status === 401 || error.status === 403) {
		return {
			message: 'The euRedact API key was not accepted',
			description: "Check the 'API Key' in the euRedact credential, or create a new key in the euRedact console.",
		};
	}
	if (error.status !== undefined && error.status >= 500) {
		return {
			message: 'The euRedact service is not available right now',
			description: `It answered ${error.status} three times in a row. Try again in a few minutes. (${error.message})`,
		};
	}
	// A gateway from before euredact-inference#470 refuses a request without a
	// country, which the node sends when the text shows none (rules-engine#281).
	// Its reason is in FastAPI's `detail`: [{ msg: "Value error, country or
	// countries is required", ... }].
	if (error.status === 422 && /country or countries is required/i.test(JSON.stringify(error.detail ?? {}))) {
		return {
			message: 'The euRedact service needs a country for this text',
			description:
				"Nothing in the text shows which country it belongs to, and this euRedact service does not infer one yet. Add 'Countries' under Options.",
		};
	}
	if (error.message.startsWith('malformed answer')) {
		return {
			message: 'The euRedact service sent an answer this node cannot read',
			description:
				"Nothing was redacted from it. A proxy between n8n and euRedact may have answered instead; check the 'Base URL' in the euRedact credential and this instance's network.",
		};
	}
	return { message: error.message, description: 'The euRedact service did not accept the request.' };
}

/**
 * GDPR Art. 9 special categories, and Art. 10 criminal data with them: the
 * detection canon files convictions, charges and suspect status under
 * SENSITIVE_ATTRIBUTE, since a placeholder of their own would disclose them,
 * so Art. 10 cannot be told apart from Art. 9 by type.
 */
export const SPECIAL_CATEGORY_TYPES = ['BIOMETRIC_REF', 'MEDICAL_CONDITION', 'SENSITIVE_ATTRIBUTE'];

/** Types only the cloud tier finds: the rules have no shape to match them on. */
export const CLOUD_ONLY_TYPES = new Set([
	'ADDRESS',
	'BIOMETRIC_REF',
	'FINANCIAL_AMOUNT',
	'JOB_TITLE',
	'LOCATION',
	'MEDICAL_CONDITION',
	'ORGANISATION_NAME',
	'PERSON_NAME',
	'SENSITIVE_ATTRIBUTE',
]);
