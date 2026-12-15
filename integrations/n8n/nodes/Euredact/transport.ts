import type { IDataObject, IExecuteFunctions, IHttpRequestOptions, JsonObject } from 'n8n-workflow';
import { NodeApiError, sleep } from 'n8n-workflow';
import { randomUUID } from 'crypto';

import {
	CloudError,
	type CloudTransport,
	type RedactResult,
	type WireResult,
	cloudErrorFor,
	failedJobError,
	isQuota,
	jobFailed,
	grouping,
	type Grouping,
	SDK_VERSION,
	toResult,
} from './core';

declare const __N8N_NODE_VERSION__: string;

export const CREDENTIAL = 'euredactApi';
export const DEFAULT_BASE_URL = 'https://api.euredact.dev';

/** Statuses retried with backoff, as the SDK's own client does. */
const RETRY_STATUS = new Set([429, 500, 502, 503, 504]);
const MAX_RETRIES = 3;
const MAX_BACKOFF_MS = 30_000;
/** Per request; the service holds a connection open for its sync window. */
const REQUEST_TIMEOUT_MS = 90_000;
/** Total budget for a document that outlives the sync window and is polled. */
const POLL_TIMEOUT_MS = 900_000;

/**
 * Who is calling: this node and its version, and the SDK it bundles
 * (rules-engine#235). `n8n` is the name reserved for this package.
 */
const IDENTITY = {
	'X-Euredact-Client': `n8n/${__N8N_NODE_VERSION__}`,
	'X-Euredact-SDK': `euredact-js/${SDK_VERSION}`,
};

/** Plain http only to this machine, as the SDK's configure() allows. */
export function checkBaseUrl(baseUrl: string): string {
	// Without a scheme, https:// is meant: "api.euredact.dev" (rules-engine#295).
	const url = baseUrl.replace(/\/+$/, '').replace(/^(?![a-z][a-z0-9+.-]*:\/\/)/i, 'https://');
	const m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)/i.exec(url);
	const scheme = m?.[1].toLowerCase();
	const host = m?.[2].toLowerCase() ?? '';
	if (scheme === 'https' && host) return url;
	if (scheme === 'http' && ['localhost', '127.0.0.1', '[::1]'].includes(host)) return url;
	throw new CloudError(
		`refusing base URL ${JSON.stringify(baseUrl)}: it must start with https:// (plain http:// ` +
			'only to localhost), because the API key and the text would otherwise travel unencrypted',
	);
}

interface FullResponse {
	statusCode: number;
	headers: Record<string, string | string[] | undefined>;
	body: unknown;
}

function header(response: FullResponse, name: string): string | undefined {
	const value = response.headers[name.toLowerCase()];
	return Array.isArray(value) ? value[0] : value;
}

function retryAfterMs(response: FullResponse | undefined): number | null {
	const raw = response ? header(response, 'retry-after') : undefined;
	if (!raw) return null;
	const seconds = Number(raw);
	return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : null;
}

function backoffMs(attempt: number, retryAfter: number | null): number {
	if (retryAfter !== null) return Math.min(retryAfter, MAX_BACKOFF_MS);
	return Math.min(MAX_BACKOFF_MS, Math.random() * 2 ** attempt * 1000);
}

function asPayload(body: unknown): Record<string, unknown> {
	if (typeof body === 'string') {
		try {
			body = JSON.parse(body);
		} catch {
			return { error: body };
		}
	}
	return body !== null && typeof body === 'object' && !Array.isArray(body)
		? (body as Record<string, unknown>)
		: {};
}

/**
 * An answer to a redaction: it must carry its `entities`. A 200 without them
 * (a proxy's HTML page, a truncated body) would otherwise read as "the model
 * found nothing" and leave names in clear (rules-engine#246).
 */
function wellFormed(payload: Record<string, unknown>): WireResult {
	if (!Array.isArray(payload.entities)) {
		throw new CloudError('malformed answer from the euRedact service: no entities');
	}
	return payload as WireResult;
}

/**
 * The euRedact service, reached through n8n's request helper with the
 * user's euRedact credential: the API key never leaves n8n's credential store
 * except in the Authorization header n8n adds. Handed to `new EuRedact({
 * cloudClient })`, so the SDK still runs the rules on this instance first and
 * sends only the text they leave (rules-engine#242).
 */
export class N8nTransport implements CloudTransport {
	private readonly baseUrl: string;

	constructor(
		private readonly ctx: IExecuteFunctions,
		baseUrl: string,
	) {
		this.baseUrl = checkBaseUrl(baseUrl || DEFAULT_BASE_URL);
	}

	async redact(
		text: string,
		options: { country?: string; countries?: string[]; countriesInferred?: boolean; idempotencyKey?: string },
	): Promise<RedactResult> {
		// A retry after a timeout must not create a second job or a second usage row.
		const key = options.idempotencyKey ?? randomUUID();
		// Several countries also go as `countries`, which the gateway merges
		// (rules-engine#209). None: neither, and the gateway infers them; ones
		// the core inferred are flagged, so they are recorded as inferred, not
		// declared (rules-engine#281).
		const body = {
			text,
			...(options.country ? { country: options.country.toUpperCase() } : {}),
			...(options.countries && options.countries.length > 1 ? { countries: options.countries } : {}),
			...(options.country && options.countriesInferred ? { countries_inferred: true } : {}),
			language: '',
			priority: 'interactive',
		};
		const response = await this.send({ method: 'POST', url: '/v1/redact', body }, key);
		if (response.statusCode === 202) {
			const payload = asPayload(response.body);
			const location =
				header(response, 'location') ??
				(typeof payload.location === 'string' ? payload.location : undefined) ??
				`/v1/jobs/${String(payload.job_id ?? '')}`;
			return toResult(wellFormed((await this.poll(location, key)) as Record<string, unknown>), text);
		}
		return toResult(wellFormed(asPayload(response.body)), text);
	}

	/** With `parts` and `groups`, one row per (part, name), each part's numbering kept (rules-engine#247),
	 *  and `bases` with them; the answer names the people of the document (rules-engine#248). */
	async groupPeople(
		names: string[],
		options?: { parts: number[]; groups: Array<number | null>; bases?: Array<string | null> },
	): Promise<Grouping> {
		const body = options ? { names, ...options } : { names };
		const response = await this.send({ method: 'POST', url: '/v1/people/group', body }, null);
		return grouping(asPayload(response.body), names.length);
	}

	/** One request, retried on the statuses the service asks to retry. */
	private async send(
		request: Pick<IHttpRequestOptions, 'method' | 'url' | 'body'>,
		idempotencyKey: string | null,
	): Promise<FullResponse> {
		for (let attempt = 0; ; attempt++) {
			let response: FullResponse | undefined;
			try {
				response = await this.request({
					...request,
					headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {},
				});
			} catch (error) {
				// The connection failed: no answer to read, so retry or give up.
				if (attempt >= MAX_RETRIES) {
					throw new NodeApiError(this.ctx.getNode(), { message: (error as Error).message } as JsonObject, {
						message: 'Could not reach the euRedact service',
						description: `Tried ${MAX_RETRIES + 1} times: ${(error as Error).message}. Check the 'Base URL' in the euRedact credential and this instance's network.`,
					});
				}
			}
			if (response) {
				const payload = asPayload(response.body);
				if (response.statusCode === 200 || response.statusCode === 202) return response;
				if (
					!RETRY_STATUS.has(response.statusCode) ||
					attempt >= MAX_RETRIES ||
					(response.statusCode === 429 && isQuota(payload)) ||
					jobFailed(response.statusCode, payload)
				) {
					throw cloudErrorFor(response.statusCode, payload);
				}
			}
			await sleep(backoffMs(attempt, retryAfterMs(response)));
		}
	}

	/** Polls a job until it has an answer, a failure, or the time is up. */
	private async poll(location: string, key: string): Promise<WireResult> {
		const url = location;
		const deadline = Date.now() + POLL_TIMEOUT_MS;
		let delay = 500;
		for (;;) {
			const response = await this.request({
				method: 'GET',
				url,
				headers: { 'Idempotency-Key': key },
			});
			const payload = asPayload(response.body);
			if (response.statusCode === 200 && payload.redacted_text !== undefined) {
				return payload as WireResult;
			}
			if (jobFailed(response.statusCode, payload)) {
				throw failedJobError(payload, url.replace(/\/+$/, '').split('/').pop() || null);
			}
			if (response.statusCode !== 200 && !RETRY_STATUS.has(response.statusCode)) {
				throw cloudErrorFor(response.statusCode, payload);
			}
			if (Date.now() >= deadline) {
				throw new CloudError(`document did not complete within ${POLL_TIMEOUT_MS / 1000}s (${url})`);
			}
			await sleep(retryAfterMs(response) ?? delay);
			delay = Math.min(delay * 1.5, 5000);
		}
	}

	private async request(options: Omit<IHttpRequestOptions, 'url'> & { url: string }): Promise<FullResponse> {
		const absolute = options.url.startsWith('http');
		if (absolute && !options.url.startsWith(this.baseUrl + '/')) {
			// A job location on another host: never send the key there.
			throw new CloudError(`refusing to poll ${options.url}: not on ${this.baseUrl}`);
		}
		return (await this.ctx.helpers.httpRequestWithAuthentication.call(this.ctx, CREDENTIAL, {
			...options,
			url: absolute ? options.url : `${this.baseUrl}${options.url}`,
			headers: { ...IDENTITY, ...(options.headers as IDataObject) },
			json: true,
			returnFullResponse: true,
			ignoreHttpStatusErrors: true,
			timeout: REQUEST_TIMEOUT_MS,
		})) as FullResponse;
	}
}
