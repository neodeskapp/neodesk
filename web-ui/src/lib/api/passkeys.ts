/**
 * Passkeys and security keys (routes/auth/passkey.go): the server calls,
 * and the browser's WebAuthn ceremony between the options the server hands
 * out and the answer it checks. Every ceremony is two requests; the server
 * keeps the challenge in the session.
 */

import * as v from 'valibot';
import { api, Ok } from './client';
import { SignInResult } from './signin';

/** Whether this page can use passkeys at all: a browser with WebAuthn, on a secure page */
export function passkeysSupported(): boolean {
	return (
		typeof window !== 'undefined' &&
		window.isSecureContext === true &&
		typeof window.PublicKeyCredential === 'function' &&
		typeof navigator !== 'undefined' &&
		!!navigator.credentials
	);
}

/** The person closed the browser's passkey dialog, or it timed out */
export class PasskeyCancelled extends Error {
	constructor() {
		super('passkey cancelled');
		this.name = 'PasskeyCancelled';
	}
}

export function fromBase64url(text: string): ArrayBuffer {
	const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
	const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
	const bin = atob(padded);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out.buffer;
}

export function toBase64url(buf: ArrayBuffer | ArrayBufferView | null | undefined): string {
	if (!buf) return '';
	// ArrayBuffer.isView, not instanceof: a buffer from another realm (a frame) fails instanceof
	const bytes = ArrayBuffer.isView(buf)
		? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
		: new Uint8Array(buf as ArrayBuffer);
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

type Json = Record<string, unknown>;

interface Descriptor {
	id: string;
	type: string;
	transports?: string[];
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
	if (!Array.isArray(list)) return undefined;
	return (list as Descriptor[]).map((d) => ({
		...d,
		id: fromBase64url(d.id),
		type: 'public-key',
		transports: d.transports as AuthenticatorTransport[] | undefined
	}));
}

/** The server's options for navigator.credentials.create, with the bytes the browser wants as bytes */
export function creationOptions(options: unknown): CredentialCreationOptions {
	const pk = { ...((options as Json).publicKey as Json) };
	const user = { ...(pk.user as Json) };
	return {
		publicKey: {
			...(pk as unknown as PublicKeyCredentialCreationOptions),
			challenge: fromBase64url(pk.challenge as string),
			user: { ...(user as unknown as PublicKeyCredentialUserEntity), id: fromBase64url(user.id as string) },
			excludeCredentials: descriptors(pk.excludeCredentials)
		}
	};
}

/** The server's options for navigator.credentials.get */
export function requestOptions(options: unknown): CredentialRequestOptions {
	const pk = { ...((options as Json).publicKey as Json) };
	return {
		publicKey: {
			...(pk as unknown as PublicKeyCredentialRequestOptions),
			challenge: fromBase64url(pk.challenge as string),
			allowCredentials: descriptors(pk.allowCredentials)
		}
	};
}

/** The browser's answer as the JSON the server reads (the same as PublicKeyCredential.toJSON) */
export function credentialJSON(cred: PublicKeyCredential): Json {
	const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
	const response: Json = { clientDataJSON: toBase64url(r.clientDataJSON) };
	if ('attestationObject' in r && r.attestationObject) {
		response.attestationObject = toBase64url(r.attestationObject);
		if (typeof r.getTransports === 'function') response.transports = r.getTransports();
	}
	if ('authenticatorData' in r && r.authenticatorData) {
		response.authenticatorData = toBase64url(r.authenticatorData);
		response.signature = toBase64url(r.signature);
		if (r.userHandle) response.userHandle = toBase64url(r.userHandle);
	}
	return {
		id: cred.id,
		rawId: toBase64url(cred.rawId),
		type: cred.type,
		authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
		response,
		clientExtensionResults: cred.getClientExtensionResults()
	};
}

function cancelled(err: unknown): boolean {
	return err instanceof DOMException && (err.name === 'NotAllowedError' || err.name === 'AbortError');
}

/** Runs navigator.credentials.create with the server's options */
export async function browserCreate(options: unknown): Promise<Json> {
	let cred: Credential | null;
	try {
		cred = await navigator.credentials.create(creationOptions(options));
	} catch (err) {
		if (cancelled(err)) throw new PasskeyCancelled();
		throw err;
	}
	if (!cred) throw new PasskeyCancelled();
	return credentialJSON(cred as PublicKeyCredential);
}

/** Runs navigator.credentials.get with the server's options */
export async function browserGet(options: unknown, signal?: AbortSignal): Promise<Json> {
	let cred: Credential | null;
	try {
		cred = await navigator.credentials.get({ ...requestOptions(options), signal });
	} catch (err) {
		if (cancelled(err)) throw new PasskeyCancelled();
		throw err;
	}
	if (!cred) throw new PasskeyCancelled();
	return credentialJSON(cred as PublicKeyCredential);
}

const OptionsAnswer = v.looseObject({ success: v.literal(true), options: v.unknown() });

export const Passkey = v.looseObject({
	id: v.number(),
	name: v.string(),
	rp_id: v.string(),
	passwordless: v.boolean(),
	synced: v.boolean(),
	created_at: v.number(),
	last_used_at: v.optional(v.number(), 0)
});
export type Passkey = v.InferOutput<typeof Passkey>;

export const PasskeyList = v.looseObject({
	available: v.boolean(),
	rp_id: v.string(),
	passkeys: v.array(Passkey),
	signin_allowed: v.boolean(),
	required: v.boolean(),
	needs_password: v.boolean(),
	recovery_codes_left: v.number()
});
export type PasskeyList = v.InferOutput<typeof PasskeyList>;

/** GET /api/auth/passkeys: the signed-in account's passkeys */
export async function listPasskeys(signal?: AbortSignal): Promise<PasskeyList> {
	const res = await api(v.looseObject({ data: PasskeyList }), '/api/auth/passkeys', { signal });
	return res.data;
}

const Added = v.looseObject({
	success: v.literal(true),
	data: v.optional(Passkey),
	redirect: v.optional(v.string()),
	recoveryCodes: v.optional(v.array(v.string()), [])
});
export type PasskeyAdded = v.InferOutput<typeof Added>;

/**
 * Adds a passkey: the options (with the password where the account has
 * one), the browser makes the passkey, the server stores it. During a
 * sign-in that waits for the passkey its role requires, the answer is that
 * of a finished sign-in.
 */
export async function addPasskey(
	name: string,
	opts: { password?: string; return?: string; anonymous?: boolean } = {}
): Promise<PasskeyAdded> {
	const anonymous = opts.anonymous ?? false;
	const { options } = await api(OptionsAnswer, '/api/auth/passkeys/register/options', {
		method: 'POST',
		body: opts.password ? { password: opts.password } : {},
		allowAnonymous: anonymous
	});
	const credential = await browserCreate(options);
	return api(Added, '/api/auth/passkeys/register', {
		method: 'POST',
		body: { name, credential, ...(opts.return ? { return: opts.return } : {}) },
		allowAnonymous: anonymous
	});
}

export function renamePasskey(id: number, name: string): Promise<unknown> {
	return api(Ok, `/api/auth/passkeys/${id}`, { method: 'PATCH', body: { name } });
}

export function removePasskey(id: number, proof: { password?: string; code?: string }): Promise<unknown> {
	return api(Ok, `/api/auth/passkeys/${id}`, { method: 'DELETE', body: proof });
}

/**
 * Signs in with a passkey. step "second" is the second step after the
 * password; otherwise the passkey names the account itself.
 */
export async function signInWithPasskey(body: {
	step?: 'second';
	clientFingerprint: string;
	return?: string;
}): Promise<SignInResult> {
	const step = body.step ? { step: body.step } : {};
	const { options } = await api(OptionsAnswer, '/api/auth/passkeys/signin/options', {
		method: 'POST',
		body: step,
		allowAnonymous: true
	});
	const credential = await browserGet(options);
	return api(SignInResult, '/api/auth/passkeys/signin', {
		method: 'POST',
		body: { ...body, credential },
		allowAnonymous: true
	});
}

const ProofAnswer = v.looseObject({ data: v.looseObject({ proof: v.string() }) });

/**
 * Confirms the signed-in person with one of the account's passkeys and
 * returns a proof that works once, for two minutes, where the code of the
 * authenticator app is asked.
 */
export async function confirmWithPasskey(): Promise<string> {
	const { options } = await api(OptionsAnswer, '/api/auth/passkeys/confirm/options', {
		method: 'POST',
		body: {}
	});
	const credential = await browserGet(options);
	const res = await api(ProofAnswer, '/api/auth/passkeys/confirm', { method: 'POST', body: { credential } });
	return res.data.proof;
}

/** GET /api/users/{id}/passkeys: an account's passkeys, for the user's page */
export async function userPasskeys(id: number | string, signal?: AbortSignal): Promise<Passkey[]> {
	const res = await api(
		v.looseObject({ data: v.array(Passkey) }),
		`/api/users/${encodeURIComponent(String(id))}/passkeys`,
		{
			signal
		}
	);
	return res.data;
}
