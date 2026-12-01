/**
 * /remote/guest with a link the server refuses: the page says so in its
 * own language. The API server's reason ("invalid or expired guest link",
 * "guest link revoked") is English and was shown as it came.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { setStrings } from '../../../src/lib/i18n/i18n.svelte.ts';

vi.setConfig({ testTimeout: 30_000 });

const calls = vi.hoisted(() => ({ info: vi.fn() }));
vi.mock('#lib/api/remote.ts', () => ({ getGuestInfo: calls.info }));

const page = {
	appName: 'NeoDesk',
	appVersion: '1',
	branding: {},
	languages: [],
	csrfToken: ''
};

beforeEach(() => {
	setStrings('de', 'ltr', {
		guest_access: {
			invalid_title: 'Ungültiger Gastlink',
			expired: 'Dieser Gastlink ist ungültig oder abgelaufen.',
			missing_token: 'Diesem Gastlink fehlt das Token.'
		}
	});
});
afterEach(() => {
	cleanup();
	vi.clearAllMocks();
});

async function open() {
	const Page = (await import('../../../src/routes/(remote)/remote/guest/+page.svelte')).default;
	render(Page);
}

test.each(['invalid or expired guest link', 'guest link revoked'])(
	'a refused link (%s) is described in the page language',
	async (reason) => {
		calls.info.mockResolvedValue({ success: false, code: 'invalid', error: reason, page });
		await open();
		expect(await screen.findByText('Dieser Gastlink ist ungültig oder abgelaufen.')).toBeTruthy();
		expect(screen.queryByText(reason)).toBeNull();
	}
);

test('a link without a token keeps the text the console sent', async () => {
	calls.info.mockResolvedValue({
		success: false,
		code: 'missing_token',
		error: 'Diesem Gastlink fehlt das Token.',
		page
	});
	await open();
	expect(await screen.findByText('Diesem Gastlink fehlt das Token.')).toBeTruthy();
});
