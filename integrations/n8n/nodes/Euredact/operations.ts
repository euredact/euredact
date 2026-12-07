import { EntityType, EuRedact, restore, type Detection, type RedactResult } from './core';

export type Mode = 'rules' | 'cloud';
export type Replacement = 'label' | 'mask' | 'partial' | 'token';

export interface ScanOptions {
	mode: Mode;
	countries: string[];
	excludeTypes: string[];
	allowlist: string[];
	detectDates: boolean;
}

export interface RedactOptions extends ScanOptions {
	replacement: Replacement;
	maskChar: string;
	tokenKey: string | null;
	groupNames: boolean;
}

/** Every entity type name, once, for the "Ignore Types" list. */
export const ENTITY_TYPES: string[] = [...new Set(Object.values(EntityType) as string[])].sort();

/** "BE, nl" -> ["BE", "NL"]. */
export function parseList(value: string, upper = false): string[] {
	return value
		.split(',')
		.map((part) => part.trim())
		.filter((part) => part !== '')
		.map((part) => (upper ? part.toUpperCase() : part));
}

function scanArgs(options: ScanOptions) {
	return {
		countries: options.countries.length > 0 ? options.countries : null,
		mode: options.mode,
		excludeTypes: options.excludeTypes.length > 0 ? options.excludeTypes : null,
		allowlist: options.allowlist.length > 0 ? options.allowlist : null,
		detectDates: options.detectDates,
		cache: false,
	};
}

/** A detection as the node outputs it: plain JSON, no class instances. */
export function detectionJson(d: Detection) {
	return {
		type: String(d.entityType),
		text: d.text,
		start: d.start,
		end: d.end,
		source: String(d.source),
		...(d.rule ? { rule: d.rule } : {}),
	};
}

export async function detect(sdk: EuRedact, text: string, options: ScanOptions): Promise<RedactResult> {
	return sdk.redactAsync(text, scanArgs(options));
}

export async function redact(sdk: EuRedact, text: string, options: RedactOptions): Promise<RedactResult> {
	const base = scanArgs(options);
	switch (options.replacement) {
		case 'token':
			return sdk.redactAsync(text, {
				...base,
				tokenize: true,
				groupNames: options.groupNames,
				...(options.tokenKey ? { tokenKey: options.tokenKey } : {}),
			});
		case 'mask':
		case 'partial':
			return sdk.redactAsync(text, {
				...base,
				maskStyle: options.replacement,
				...(options.maskChar ? { maskChar: options.maskChar } : {}),
			});
		default:
			return sdk.redactAsync(text, base);
	}
}

/** The token mapping as it comes from a previous Redact step: an object, or its JSON. */
export function parseTokens(value: unknown): Record<string, string> {
	const parsed = typeof value === 'string' ? (JSON.parse(value) as unknown) : value;
	if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
		throw new Error('Tokens must be an object of token to original value, as Redact outputs it');
	}
	for (const [token, original] of Object.entries(parsed)) {
		if (typeof original !== 'string') {
			throw new Error(`Tokens: the value of ${JSON.stringify(token)} is not text`);
		}
	}
	return parsed as Record<string, string>;
}

export function restoreText(text: string, tokens: Record<string, string>): string {
	return restore(text, tokens);
}
