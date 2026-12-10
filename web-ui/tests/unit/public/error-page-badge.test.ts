/**
 * The app's error page and the "Powered by NeoDesk" badge: a signed-in
 * person gets the error inside the console shell, which carries no badge
 * (the console names NeoDesk in its side bar); a visitor gets the
 * standalone page with the badge.
 */
import { cleanup, render } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const signin = vi.hoisted(() => ({ signed_in: true }));

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));
vi.mock('$app/state', () => ({
	page: { route: { id: null }, url: new URL('http://localhost/nowhere'), status: 404, error: null }
}));
vi.mock('#lib/api/signin.ts', () => ({
	getLoginPage: async () => ({ signed_in: signin.signed_in, app_name: 'Fernhill IT' })
}));
vi.mock('#lib/state/session.svelte.ts', () => ({
	session: { ready: false, raw: null, user: { username: 'admin', role: 'admin' }, app_name: 'Fernhill IT' },
	startSession: async () => {}
}));
vi.mock('#lib/state/theme.svelte.ts', () => ({ theme: { shown: 'light' }, initTheme: () => {} }));
vi.mock('#lib/shell/Console.svelte', async () => ({
	default: (await import('./fixtures/ShellStub.svelte')).default
}));
vi.mock('#lib/public/boot.svelte.ts', () => ({
	publicPage: { ready: true, failed: false },
	startPublic: async () => {},
	dropEarlySession: () => {}
}));

const ErrorRoute = (await import('../../../src/routes/+error.svelte')).default;

type BootWindow = { __ND_BOOT__?: Record<string, unknown> };
const badge = () => document.querySelector('footer.powered-by-badge');

beforeEach(() => {
	(window as unknown as BootWindow).__ND_BOOT__ = { powered_by: true };
});
afterEach(() => {
	cleanup();
	(window as unknown as BootWindow).__ND_BOOT__ = undefined;
});

describe('the error page in custom branding mode', () => {
	test('inside the console shell it carries no badge', async () => {
		signin.signed_in = true;
		render(ErrorRoute);
		await vi.waitFor(() => expect(document.querySelector('[data-shell]')).not.toBeNull());
		expect(badge()).toBeNull();
		expect(document.documentElement).not.toHaveAttribute('data-powered-by');
	});

	test('the standalone page for a visitor carries it', async () => {
		signin.signed_in = false;
		render(ErrorRoute);
		await vi.waitFor(() => expect(document.querySelector('[data-shell]')).toBeNull());
		await vi.waitFor(() => expect(badge()).not.toBeNull());
	});
});
