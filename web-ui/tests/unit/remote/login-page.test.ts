/**
 * /remote/login: an account with a second factor gets the code step after
 * its password, and the page signs in only after the code.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';

vi.setConfig({ testTimeout: 30_000 });

const calls = vi.hoisted(() => ({ info: vi.fn(), signIn: vi.fn(), verify: vi.fn() }));
vi.mock('#lib/api/remote.ts', () => ({
	getLoginInfo: calls.info,
	signIn: calls.signIn,
	verifyTotp: calls.verify
}));
vi.mock('#lib/remote/secure-store.ts', () => ({
	secureStore: () => ({
		loadCredentials: () => Promise.reject(new Error('nothing stored')),
		saveCredentials: () => Promise.resolve()
	})
}));

afterEach(() => {
	cleanup();
	vi.clearAllMocks();
});

test('a password that needs a second factor leads to the code step', async () => {
	calls.info.mockResolvedValue({
		success: true,
		signed_in: false,
		return_url: '/remote',
		app_name: 'NeoDesk',
		app_version: '1',
		branding: {},
		languages: [],
		csrf_token: 'csrf-1'
	});
	calls.signIn.mockResolvedValue({ success: true, totp_required: true });
	const assign = vi.fn();
	vi.stubGlobal('location', { ...window.location, search: '', assign });
	const Page = (await import('../../../src/routes/(remote)/remote/login/+page.svelte')).default;
	render(Page);
	const user = userEvent.setup();
	await user.type(await screen.findByLabelText('Username'), 'alice');
	await user.type(screen.getByLabelText('Password'), 'Some-Pass-1!');
	await user.click(screen.getByRole('button', { name: 'Sign in' }));
	expect(await screen.findByLabelText('Authentication code')).toBeTruthy();
	expect(calls.signIn).toHaveBeenCalledWith('alice', 'Some-Pass-1!');
	expect(assign).not.toHaveBeenCalled();
	vi.unstubAllGlobals();
});
