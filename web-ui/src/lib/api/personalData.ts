/**
 * Export and erasure of one account's personal data (user.personal_data).
 * Both ask the signed-in admin to prove again to be themselves, as Sign
 * in as does: their own password (and two-factor code or passkey). The
 * server says first what each asks for and whether it may go on (GET
 * /api/users/{id}/personal-data); an erasure is refused with 409 while
 * recordings of the account's sessions are under legal hold, and the
 * answer lists them.
 */

import * as v from 'valibot';
import { ApiError, api, clientMessages, getCsrfToken, wrapped } from './client.ts';

const Allowed = v.looseObject({
	allowed: v.boolean(),
	code: v.optional(v.string(), ''),
	error: v.optional(v.string(), '')
});

export const HeldRecording = v.looseObject({
	id: v.string(),
	device_id: v.optional(v.string(), ''),
	device_name: v.optional(v.string(), ''),
	started_ms: v.optional(v.number(), 0),
	reason: v.optional(v.string(), ''),
	by: v.optional(v.string(), '')
});
export type HeldRecording = v.InferOutput<typeof HeldRecording>;

const count = v.optional(v.number(), 0);

export const PersonalDataCheck = v.looseObject({
	id: v.number(),
	username: v.string(),
	needs: v.looseObject({
		password: v.boolean(),
		code: v.boolean(),
		passkey: v.optional(v.boolean(), false),
		app: v.optional(v.boolean(), true)
	}),
	export: Allowed,
	erase: Allowed,
	/** The directory or single sign-on the account comes from, '' for a local one */
	provider: v.optional(v.string(), ''),
	counts: v.looseObject({
		audit_entries: count,
		tickets: count,
		ticket_comments: count,
		chat_messages: count,
		direct_conversations: count,
		sessions: count,
		connection_sessions: count,
		api_tokens: count,
		passkeys: count,
		client_sign_ins: count,
		other_records: count,
		recordings: count
	}),
	held: v.optional(v.array(HeldRecording), [])
});
export type PersonalDataCheck = v.InferOutput<typeof PersonalDataCheck>;

export interface StepUp {
	password?: string;
	code?: string;
}

/** What the recordings of the sessions the account ran become */
export type RecordingsChoice = 'delete' | 'keep';

const userPath = (id: number | string, rest: string) =>
	`/api/users/${encodeURIComponent(String(id))}/${rest}`;

export function checkPersonalData(id: number | string, signal?: AbortSignal): Promise<PersonalDataCheck> {
	return api(wrapped(PersonalDataCheck), userPath(id, 'personal-data'), { signal });
}

/** The ZIP with everything the server keeps about the account */
export async function exportPersonalData(
	id: number | string,
	body: StepUp
): Promise<{ blob: Blob; filename: string }> {
	let res: Response;
	try {
		res = await fetch(userPath(id, 'personal-data/export'), {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
			body: JSON.stringify(body)
		});
	} catch {
		throw new ApiError(clientMessages.network, 0);
	}
	if (!res.ok) {
		let data: unknown = null;
		try {
			data = await res.json();
		} catch {
			/* not JSON */
		}
		const o = (data && typeof data === 'object' ? data : {}) as { error?: unknown; code?: unknown };
		const message =
			typeof o.error === 'string' && o.error
				? o.error
				: res.status === 403
					? clientMessages.permission
					: clientMessages.failed.replace('{status}', String(res.status));
		throw new ApiError(message, res.status, { code: typeof o.code === 'string' ? o.code : undefined, data });
	}
	const blob = await res.blob();
	const match = (res.headers.get('Content-Disposition') ?? '').match(/filename="?([^";]+)"?/i);
	return { blob, filename: match?.[1] || `neodesk-personal-data-${id}.zip` };
}

/** Erases the account; the recordings choice is required */
export function eraseAccount(
	id: number | string,
	body: StepUp & { recordings: RecordingsChoice }
): Promise<unknown> {
	return api(v.unknown(), userPath(id, 'erase'), { method: 'POST', body });
}

/** The held recordings an erasure's 409 lists */
export function heldOf(err: unknown): HeldRecording[] {
	if (!(err instanceof ApiError) || err.code !== 'personal_data_held') return [];
	const data = err.data as { held?: unknown } | null;
	const parsed = v.safeParse(v.array(HeldRecording), data?.held);
	return parsed.success ? parsed.output : [];
}
