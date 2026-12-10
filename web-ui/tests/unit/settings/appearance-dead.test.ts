/**
 * Appearance: no control for a setting nothing reads (BUGS L360). Glass
 * surfaces wrote style variables no console style reads: the form neither
 * offers nor sends them. The application description (L371) has a row
 * again since the hoster branding: the console's pages carry it as their
 * description.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

vi.mock('#lib/api/settings.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/settings.ts')>()),
	getBranding: vi.fn(async () => ({
		data: {
			app_name: 'Desk',
			app_description: 'Old text',
			glass_enabled: 'true',
			glass_color: '#102030',
			bg_type: 'none'
		},
		readability: null,
		mode: 'custom'
	})),
	listBackgrounds: vi.fn(async () => []),
	listLocalFonts: vi.fn(async () => []),
	listProfiles: vi.fn(async () => []),
	listThemes: vi.fn(async () => []),
	saveBranding: vi.fn(async (body: Record<string, unknown>) => ({ data: body, readability: null }))
}));

import * as settingsApi from '../../../src/lib/api/settings.ts';
import BrandingTab from '../../../src/lib/settings/tabs/BrandingTab.svelte';
import { session } from '../../../src/lib/state/session.svelte.ts';

beforeEach(() => {
	session.isSuperAdmin = true;
	vi.mocked(settingsApi.saveBranding).mockClear();
});

afterEach(() => {
	cleanup();
	session.isSuperAdmin = false;
});

describe('appearance controls without an effect', () => {
	test('no glass surfaces in the form or in the save; the description is a field', async () => {
		const user = userEvent.setup();
		render(BrandingTab);
		await vi.waitFor(() =>
			expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull()
		);
		const name = await screen.findByLabelText('branding.app_name');
		await vi.waitFor(() => expect(name).toHaveValue('Desk'));
		expect(document.getElementById('glass-enabled')).toBeNull();
		expect(document.getElementById('glass-color')).toBeNull();
		expect(screen.getByLabelText('branding.description')).toHaveValue('Old text');

		await user.clear(name);
		await user.type(name, 'Help desk');
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() => expect(settingsApi.saveBranding).toHaveBeenCalledTimes(1));
		const sent = vi.mocked(settingsApi.saveBranding).mock.calls[0]![0] as Record<string, unknown>;
		expect(sent.app_name).toBe('Help desk');
		expect(sent.app_description).toBe('Old text');
		for (const key of ['glass_enabled', 'glass_color', 'glass_blur', 'glass_opacity']) {
			expect(sent).not.toHaveProperty(key);
		}
	}, 20_000);
});
