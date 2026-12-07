/**
 * A device's response actions (docs/device-response.md): end its
 * sessions, block or allow new ones, lock it, message its user, isolate or
 * release it. The console passes them to the server as the signed-in
 * account, which checks each action's permission.
 */
import * as v from 'valibot';
import { ApiError, api } from './client.ts';

export const RESPONSE_ACTIONS = [
	'end_sessions',
	'lock_screen',
	'message',
	'block_sessions',
	'allow_sessions',
	'isolate',
	'release'
] as const;
export type ResponseKind = (typeof RESPONSE_ACTIONS)[number];

const Port = v.object({ port: v.number(), proto: v.string() });

export const AllowEntry = v.object({
	role: v.string(),
	host: v.string(),
	ports: v.optional(v.array(Port), [])
});
export type AllowEntry = v.InferOutput<typeof AllowEntry>;

export const ResponseAction = v.object({
	action_id: v.string(),
	action: v.string(),
	status: v.string(),
	code: v.optional(v.string(), ''),
	message: v.optional(v.string(), ''),
	revision: v.optional(v.number(), 0),
	requested_by: v.optional(v.string(), ''),
	requested_at: v.optional(v.nullable(v.string()), null),
	expires_at: v.optional(v.nullable(v.string()), null),
	shown_at: v.optional(v.nullable(v.string()), null),
	finished_at: v.optional(v.nullable(v.string()), null)
});
export type ResponseAction = v.InferOutput<typeof ResponseAction>;

export const ResponseView = v.object({
	device_id: v.string(),
	capabilities: v.object({
		end_sessions: v.optional(v.string(), 'legacy'),
		lock_screen: v.optional(v.boolean(), false),
		message: v.optional(v.boolean(), false),
		block_sessions: v.optional(v.string(), 'server_only'),
		isolate: v.optional(v.boolean(), false)
	}),
	state: v.object({
		blocked: v.optional(v.boolean(), false),
		blocked_since: v.optional(v.nullable(v.string()), null),
		blocked_by: v.optional(v.string(), ''),
		block_on_device: v.optional(v.string(), ''),
		isolated: v.optional(v.boolean(), false),
		isolated_since: v.optional(v.nullable(v.string()), null),
		isolated_until: v.optional(v.nullable(v.string()), null),
		isolated_by: v.optional(v.string(), ''),
		isolation: v.optional(v.string(), 'none'),
		report: v.optional(
			v.nullable(
				v.object({
					revision: v.optional(v.number(), 0),
					released_by: v.optional(v.string(), ''),
					allow_version: v.optional(v.string(), '')
				})
			),
			null
		),
		report_at: v.optional(v.nullable(v.string()), null)
	}),
	allow_version: v.optional(v.string(), ''),
	allow: v.optional(v.array(AllowEntry), []),
	protected: v.optional(v.array(v.string()), []),
	actions: v.optional(v.array(ResponseAction), []),
	rollback_minutes: v.optional(v.number(), 10)
});
export type ResponseView = v.InferOutput<typeof ResponseView>;

const Taken = v.object({ action: ResponseAction });

const path = (id: string) => `/api/devices/${encodeURIComponent(id)}/response`;

export function getResponse(id: string, signal?: AbortSignal) {
	return api(ResponseView, path(id), { signal });
}

export interface ResponseInput {
	action: ResponseKind;
	title?: string;
	text?: string;
	duration_minutes?: number;
	override_protected?: boolean;
}

export function takeResponse(id: string, input: ResponseInput) {
	return api(Taken, path(id), { method: 'POST', body: input });
}

export function cancelResponse(id: string, actionId: string) {
	return api(Taken, `${path(id)}/${encodeURIComponent(actionId)}/cancel`, { method: 'POST', body: {} });
}

/**
 * The code of a refused request: the console's own (`code`, such as
 * token_permission) or the API server's (`error`, such as
 * capability_missing), and the answer's members (`reasons` of a protected
 * host).
 */
export function refusalOf(err: unknown): { code: string; reasons: string[] } {
	if (!(err instanceof ApiError)) return { code: '', reasons: [] };
	const data = err.data && typeof err.data === 'object' ? (err.data as Record<string, unknown>) : {};
	const code = err.code ?? (typeof data.error === 'string' ? data.error : '');
	const reasons = Array.isArray(data.reasons)
		? data.reasons.filter((r): r is string => typeof r === 'string')
		: [];
	return { code, reasons };
}
