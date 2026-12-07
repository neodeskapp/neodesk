/**
 * The link to a NeoPBX phone system (docs/neopbx.md), shapes as in
 * openapi.json (NeoPBXLink, NeoPBXTest, NeoPBXMe, NeoPBXCallStarted,
 * NeoPBXIncomingPage):
 *
 *   GET  /api/integrations/neopbx           the settings, the token as set or not (server.config)
 *   PUT  /api/integrations/neopbx           change them (server.config)
 *   POST /api/integrations/neopbx/test      ask NeoPBX with them (server.config)
 *   GET  /api/integrations/neopbx/me        whether the signed-in person can call, from which extension
 *   POST /api/integrations/neopbx/call      call a number from that extension
 *   GET  /api/integrations/neopbx/incoming  the calls that ring there now, with the caller's people
 */
import * as v from 'valibot';
import { api, wrapped } from './client.ts';

const base = '/api/integrations/neopbx';

export const NeoPBXLink = v.object({
	enabled: v.boolean(),
	url: v.string(),
	token_set: v.boolean(),
	extensions: v.record(v.string(), v.string()),
	match_email: v.boolean()
});
export type NeoPBXLink = v.InferOutput<typeof NeoPBXLink>;

export const NeoPBXTest = v.object({ ok: v.boolean(), error: v.string(), duration_ms: v.number() });
export type NeoPBXTest = v.InferOutput<typeof NeoPBXTest>;

export const NeoPBXMe = v.object({ enabled: v.boolean(), extension: v.string(), error: v.string() });
export type NeoPBXMe = v.InferOutput<typeof NeoPBXMe>;

export const NeoPBXCallStarted = v.object({ call_id: v.string(), extension: v.string(), number: v.string() });

export const NeoPBXDevice = v.object({
	id: v.string(),
	name: v.string(),
	online: v.boolean(),
	connect_url: v.string()
});
export type NeoPBXDevice = v.InferOutput<typeof NeoPBXDevice>;

export const NeoPBXContact = v.object({
	id: v.string(),
	kind: v.string(),
	name: v.string(),
	company: v.string(),
	email: v.string(),
	phone: v.string(),
	open_url: v.string(),
	devices: v.array(NeoPBXDevice)
});
export type NeoPBXContact = v.InferOutput<typeof NeoPBXContact>;

export const NeoPBXIncomingCall = v.object({
	call_id: v.string(),
	number: v.string(),
	name: v.string(),
	started_at: v.string(),
	people: v.array(NeoPBXContact)
});
export type NeoPBXIncomingCall = v.InferOutput<typeof NeoPBXIncomingCall>;

export const NeoPBXIncomingPage = v.object({ items: v.array(NeoPBXIncomingCall), total: v.number() });

/** What a save sends; members left out keep their value, the token "********" too. */
export interface NeoPBXLinkInput {
	enabled?: boolean;
	url?: string;
	token?: string;
	extensions?: Record<string, string>;
	match_email?: boolean;
}

export function getNeoPBXLink(signal?: AbortSignal): Promise<NeoPBXLink> {
	return api(wrapped(NeoPBXLink), base, { signal });
}

export function saveNeoPBXLink(body: NeoPBXLinkInput): Promise<NeoPBXLink> {
	return api(wrapped(NeoPBXLink), base, { method: 'PUT', body });
}

export function testNeoPBXLink(): Promise<NeoPBXTest> {
	return api(wrapped(NeoPBXTest), `${base}/test`, { method: 'POST', body: {} });
}

export function neoPBXMe(signal?: AbortSignal): Promise<NeoPBXMe> {
	return api(wrapped(NeoPBXMe), `${base}/me`, { signal });
}

export function callThroughNeoPBX(number: string) {
	return api(wrapped(NeoPBXCallStarted), `${base}/call`, { method: 'POST', body: { number } });
}

export function incomingNeoPBXCalls(signal?: AbortSignal): Promise<NeoPBXIncomingCall[]> {
	return api(wrapped(NeoPBXIncomingPage), `${base}/incoming`, { signal }).then((p) => p.items);
}

/** The words of a failure code of the link, under neopbx.failure. */
export const FAILURES = [
	'off',
	'unreachable',
	'timeout',
	'sign_in',
	'forbidden',
	'no_extension',
	'refused',
	'bad_answer',
	'server_failed'
] as const;

export function failureKey(code: string): string {
	return (FAILURES as readonly string[]).includes(code)
		? `neopbx.failure.${code}`
		: 'neopbx.failure.unreachable';
}
