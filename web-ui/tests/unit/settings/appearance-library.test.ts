/**
 * Settings › Appearance: uploaded background pictures that nothing uses
 * can be deleted from the library, and Reset can also delete the uploaded
 * pictures (#409).
 */
import { cleanup, render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const answer = vi.hoisted(() => ({ confirm: true, messages: [] as string[] }));
vi.mock('#lib/ui/dialogs.svelte.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/ui/dialogs.svelte.ts')>()),
	confirm: vi.fn(async (o: { message: string }) => {
		answer.messages.push(o.message);
		return answer.confirm;
	})
}));
vi.mock('#lib/api/settings.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/settings.ts')>()),
	getBranding: vi.fn(async () => ({
		data: {
			appName: 'Desk',
			themeMode: 'system',
			bgType: 'image',
			bgImageUrl: '/uploads/bg-0000000000000003.png',
			customCss: ''
		},
		readability: null,
		mode: 'custom'
	})),
	listBackgrounds: vi.fn(async () => [
		{ name: 'bg-0000000000000001.png', url: '/uploads/bg-0000000000000001.png', inUse: false },
		{ name: 'bg-0000000000000002.png', url: '/uploads/bg-0000000000000002.png', inUse: true },
		{ name: 'bg-0000000000000003.png', url: '/uploads/bg-0000000000000003.png', inUse: false }
	]),
	listLocalFonts: vi.fn(async () => []),
	listProfiles: vi.fn(async () => []),
	listThemes: vi.fn(async () => []),
	deleteBackground: vi.fn(async () => ({})),
	resetBranding: vi.fn(async () => ({}))
}));

import * as settingsApi from '../../../src/lib/api/settings.ts';
import AppearanceTab from '../../../src/lib/settings/tabs/AppearanceTab.svelte';
import { session } from '../../../src/lib/state/session.svelte.ts';

beforeEach(() => {
	session.isSuperAdmin = true;
	answer.confirm = true;
	answer.messages = [];
	vi.mocked(settingsApi.deleteBackground).mockClear();
	vi.mocked(settingsApi.resetBranding).mockClear();
	vi.mocked(settingsApi.listBackgrounds).mockClear();
});

afterEach(() => {
	cleanup();
	session.isSuperAdmin = false;
});

async function loaded() {
	render(AppearanceTab);
	await vi.waitFor(() => expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull());
	await vi.waitFor(() => expect(document.querySelectorAll('.library-tile')).toHaveLength(3));
}

const tile = (n: number) => document.querySelectorAll<HTMLElement>('.library-tile')[n - 1]!;

describe('Settings › Appearance › uploaded pictures', () => {
	test('only a picture nothing uses has Delete; it asks, deletes and reloads the list', async () => {
		const user = userEvent.setup();
		await loaded();
		// in use by the settings or a saved appearance, and the one the background uses here
		expect(within(tile(2)).queryByRole('button', { name: 'actions.delete' })).toBeNull();
		expect(within(tile(3)).queryByRole('button', { name: 'actions.delete' })).toBeNull();
		const remove = within(tile(1)).getByRole('button', { name: 'actions.delete' });
		expect(remove).toHaveAccessibleDescription('bg-0000000000000001.png');
		const listed = vi.mocked(settingsApi.listBackgrounds).mock.calls.length;
		await user.click(remove);
		expect(answer.messages.at(-1)).toBe(
			'bg-0000000000000001.png is deleted from this server. This cannot be undone.'
		);
		await vi.waitFor(() =>
			expect(settingsApi.deleteBackground).toHaveBeenCalledWith('bg-0000000000000001.png')
		);
		await vi.waitFor(() =>
			expect(vi.mocked(settingsApi.listBackgrounds).mock.calls.length).toBeGreaterThan(listed)
		);
	}, 20_000);

	test('Delete answered with Cancel deletes nothing', async () => {
		const user = userEvent.setup();
		answer.confirm = false;
		await loaded();
		await user.click(within(tile(1)).getByRole('button', { name: 'actions.delete' }));
		expect(settingsApi.deleteBackground).not.toHaveBeenCalled();
	}, 20_000);

	test('the danger zone resets with or without deleting the uploaded pictures', async () => {
		const user = userEvent.setup();
		await loaded();
		const zone = screen.getByRole('heading', { name: 'Danger zone' }).closest('.danger-zone') as HTMLElement;
		await user.click(within(zone).getByRole('button', { name: /settings\.appearance\.reset_button/ }));
		await vi.waitFor(() => expect(settingsApi.resetBranding).toHaveBeenCalledWith(false));
		expect(answer.messages.at(-1)).toMatch(/uploaded pictures and fonts.*stay/);
		await user.click(within(zone).getByRole('button', { name: 'Reset and delete pictures…' }));
		await vi.waitFor(() => expect(settingsApi.resetBranding).toHaveBeenLastCalledWith(true));
		expect(answer.messages.at(-1)).toMatch(/background pictures that no saved appearance uses are deleted/);
	}, 20_000);
});
