/**
 * Sign in as… with a passkey: an admin whose second factor is a passkey
 * confirms with it at Start, and the proof the console hands out goes
 * where the code would go. An admin with the app as well types the code
 * unless they pick the passkey.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import SignInAsDialog from '../../../src/routes/(console)/users/SignInAsDialog.svelte';
import type { ConsoleUser } from '../../../src/lib/api/users.ts';

const olga = { id: 5, username: 'olga', role: 'operator' } as unknown as ConsoleUser;

function assertion(): PublicKeyCredential {
	const bytes = (s: string) => new TextEncoder().encode(s).buffer;
	return {
		id: 'a2V5',
		rawId: bytes('key'),
		type: 'public-key',
		authenticatorAttachment: 'platform',
		response: {
			clientDataJSON: bytes('{}'),
			authenticatorData: bytes('a'),
			signature: bytes('s'),
			userHandle: null
		},
		getClientExtensionResults: () => ({})
	} as unknown as PublicKeyCredential;
}

function server(needs: Record<string, boolean>) {
	const calls: { url: string; body: Record<string, unknown> | null }[] = [];
	vi.stubGlobal('fetch', (url: string, init: RequestInit = {}) => {
		calls.push({ url, body: init.body ? JSON.parse(String(init.body)) : null });
		let body: unknown = { success: true, data: { active: true } };
		if (url.endsWith('/impersonation'))
			body = { success: true, data: { allowed: true, username: 'olga', needs, minutes: 15 } };
		else if (url.endsWith('/passkeys/confirm/options'))
			body = { success: true, options: { publicKey: { challenge: 'AAEC', allowCredentials: [] } } };
		else if (url.endsWith('/passkeys/confirm'))
			body = { success: true, data: { proof: 'passkey:PROOF', expires_in_seconds: 120 } };
		return Promise.resolve(
			new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
		);
	});
	return calls;
}

beforeEach(() => {
	vi.stubGlobal('isSecureContext', true);
	vi.stubGlobal('PublicKeyCredential', function PublicKeyCredential() {});
	vi.stubGlobal('location', { ...location, assign: vi.fn() });
	Object.defineProperty(navigator, 'credentials', {
		configurable: true,
		value: { get: vi.fn(async () => assertion()), create: vi.fn() }
	});
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('Sign in as with a passkey', () => {
	test('an admin whose second factor is a passkey confirms with it and sends its proof as the code', async () => {
		const calls = server({ password: true, code: true, passkey: true, app: false });
		render(SignInAsDialog, { user: olga, onclose: () => {} });
		const user = userEvent.setup();
		await user.type(await screen.findByLabelText('impersonation.your_password'), 'secret pw');
		expect(screen.queryByLabelText('impersonation.your_code')).toBeNull();
		await user.type(screen.getByLabelText('impersonation.reason'), 'ticket 42');
		await user.click(screen.getByRole('button', { name: 'impersonation.start' }));
		await vi.waitFor(() => expect(calls.some((c) => c.url.endsWith('/impersonate'))).toBe(true));
		const start = calls.find((c) => c.url.endsWith('/impersonate'))!;
		expect(start.body).toEqual({ password: 'secret pw', code: 'passkey:PROOF', reason: 'ticket 42' });
		expect(calls.findIndex((c) => c.url.endsWith('/passkeys/confirm'))).toBeLessThan(
			calls.findIndex((c) => c.url.endsWith('/impersonate'))
		);
	});

	test('an admin with the app as well types the code unless they pick the passkey', async () => {
		const calls = server({ password: false, code: true, passkey: true, app: true });
		render(SignInAsDialog, { user: olga, onclose: () => {} });
		const user = userEvent.setup();
		await user.type(await screen.findByLabelText('impersonation.your_code'), '123456');
		expect(screen.getByRole('button', { name: 'impersonation.use_passkey' })).toBeTruthy();
		await user.type(screen.getByLabelText('impersonation.reason'), 'ticket 42');
		await user.click(screen.getByRole('button', { name: 'impersonation.start' }));
		await vi.waitFor(() => expect(calls.some((c) => c.url.endsWith('/impersonate'))).toBe(true));
		expect(calls.find((c) => c.url.endsWith('/impersonate'))!.body).toMatchObject({ code: '123456' });
		expect(calls.some((c) => c.url.includes('/passkeys/'))).toBe(false);
	});
});
