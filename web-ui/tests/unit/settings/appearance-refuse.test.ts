/**
 * Appearance: a value the server would clean or drop is refused at its
 * field with the reason, and nothing is saved (BUGS L366, L367, L368,
 * L370). The same refusal from the server lands on its field too.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { ApiError } from '../../../src/lib/api/client.ts';
import {
	LOGO_ICONS,
	appearanceProblems,
	brandingFromServer,
	type BrandingValues
} from '../../../src/lib/settings/appearance.ts';

const stored = vi.hoisted(() => ({
	data: {
		app_name: 'Desk',
		theme_mode: 'custom',
		bg_type: 'color',
		bg_color: '#102030',
		login_promo_mode: 'slides',
		login_slides: [
			{ id: 'a', image_url: '/img/login-slides/free.jpg', title: 'One' },
			{ id: 'b', image_url: '/img/login-slides/remote.jpg', title: 'Two' }
		]
	} as Record<string, unknown>
}));

vi.mock('#lib/api/settings.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/settings.ts')>()),
	getBranding: vi.fn(async () => ({ data: stored.data, readability: null, mode: 'custom' })),
	listBackgrounds: vi.fn(async () => []),
	listLocalFonts: vi.fn(async () => []),
	listProfiles: vi.fn(async () => []),
	listThemes: vi.fn(async () => []),
	saveBranding: vi.fn(async (body: Record<string, unknown>) => ({ data: body, readability: null }))
}));

import * as settingsApi from '../../../src/lib/api/settings.ts';
import AppearanceTab from '../../../src/lib/settings/tabs/AppearanceTab.svelte';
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

const base = (over: Partial<BrandingValues> = {}): BrandingValues => ({
	...brandingFromServer(stored.data),
	...over
});

describe('appearanceProblems', () => {
	test('colours, gradients, addresses, slides and logos', () => {
		const saved = base();
		const v = base({
			bg_color: 'red;}',
			bg_gradient: 'url(javascript:alert(1))',
			login_promo_mode: 'classic',
			login_bg_type: 'image',
			login_bg_image_url: 'https://example.com/a.jpg',
			agent_bg_type: 'image',
			agent_bg_image_url: 'javascript:alert(1)',
			colors: { ...saved.colors, accent_blue: '#12345g', bg_primary: '' },
			logo_type: 'icon',
			logo_icon: 'rocket_launch'
		});
		v.login_slides = [{ ...v.login_slides[0]!, image_url: 'javascript:alert(1)' }];
		expect(appearanceProblems(v, saved, { pendingLogo: false })).toEqual({
			bg_color: 'settings.appearance.refused_color',
			login_bg_image_url: 'settings.appearance.refused_outside_address',
			agent_bg_image_url: 'settings.appearance.refused_address',
			'colors.accent_blue': 'settings.appearance.refused_color',
			logo_icon: 'settings.appearance.refused_icon'
		});
		// the slides count only in the slideshow, and the sign-in background only outside it
		v.login_promo_mode = 'slides';
		v.login_slides = [
			{ ...v.login_slides[0]!, image_url: '/ok.png' },
			{ ...v.login_slides[0]!, id: 'b', image_url: '//host/a.png' }
		];
		expect(appearanceProblems(v, saved, { pendingLogo: false })).toMatchObject({
			'login_slides.1.image_url': 'settings.appearance.refused_address'
		});
		expect(appearanceProblems(v, saved, { pendingLogo: false })).not.toHaveProperty('login_bg_image_url');
	});

	test('hidden kinds, the custom colours outside Custom, and stored values pass', () => {
		const saved = base({ bg_gradient: 'javascriptalert(1))' });
		const v = base({
			theme_mode: 'dark',
			colors: { ...saved.colors, accent_red: '#12345g' },
			bg_gradient: 'javascriptalert(1))',
			login_bg_color: 'nope'
		});
		expect(appearanceProblems(v, saved, { pendingLogo: false })).toEqual({});
	});

	test("the accent colour is the brand's and checked in every theme", () => {
		const saved = base();
		for (const theme_mode of ['system', 'light', 'dark', 'custom'] as const) {
			const v = base({ theme_mode, colors: { ...saved.colors, accent_blue: '#12345g' } });
			expect(appearanceProblems(v, saved, { pendingLogo: false }), theme_mode).toEqual({
				'colors.accent_blue': 'settings.appearance.refused_color'
			});
		}
		const ok = base({ theme_mode: 'light', colors: { ...saved.colors, accent_blue: '#c2410c' } });
		expect(appearanceProblems(ok, saved, { pendingLogo: false })).toEqual({});
	});

	test('a logo kind without its content', () => {
		const saved = base();
		expect(
			appearanceProblems(base({ logo_type: 'text', logo_text: ' ' }), saved, { pendingLogo: false })
		).toEqual({
			logo_text: 'settings.appearance.refused_logo_text'
		});
		expect(
			appearanceProblems(base({ logo_type: 'svg', logo_svg: '' }), saved, { pendingLogo: false })
		).toEqual({
			logo_svg: 'settings.appearance.refused_logo_svg'
		});
		expect(
			appearanceProblems(base({ logo_type: 'image', logo_url: '' }), saved, { pendingLogo: false })
		).toEqual({
			logo_url: 'settings.appearance.refused_logo_image'
		});
		expect(
			appearanceProblems(base({ logo_type: 'image', logo_url: '' }), saved, { pendingLogo: true })
		).toEqual({});
		expect(LOGO_ICONS).toContain('dns');
		expect(
			appearanceProblems(base({ logo_type: 'icon', logo_icon: 'cloud' }), saved, { pendingLogo: false })
		).toEqual({});
	});
});

describe('the Appearance form', () => {
	test('a colour the server would clean is refused at its field, nothing is saved', async () => {
		const user = userEvent.setup();
		render(AppearanceTab);
		await vi.waitFor(() =>
			expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull()
		);
		const color = document.getElementById('bg-color-control') as HTMLInputElement;
		await fireEvent.input(color, { target: { value: 'red;}' } });
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() =>
			expect(document.getElementById('bg-color-error')?.textContent).toBe('settings.appearance.refused_color')
		);
		expect(color.getAttribute('aria-invalid')).toBe('true');
		expect(settingsApi.saveBranding).not.toHaveBeenCalled();
		// The save bar says why nothing was saved
		expect(screen.getByRole('region', { name: 'Unsaved changes' })).toHaveTextContent(
			'Not saved: settings.appearance.refused_summary'
		);
	}, 20_000);

	test('a slide with a refused address is marked, not dropped', async () => {
		const user = userEvent.setup();
		render(BrandingTab);
		const name = await screen.findByLabelText('branding.app_name');
		await vi.waitFor(() => expect(name).toHaveValue('Desk'));
		const url = document.getElementById('login-slide-1-url') as HTMLInputElement;
		await fireEvent.input(url, { target: { value: 'javascript:alert(1)' } });
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() =>
			expect(document.getElementById('login-slide-1-url-error')?.textContent).toBe(
				'settings.appearance.refused_address'
			)
		);
		expect(settingsApi.saveBranding).not.toHaveBeenCalled();
		expect(document.getElementById('login-slide-1-url')).toBeTruthy();
	}, 20_000);

	test("the server's refusal lands on its field", async () => {
		vi.mocked(settingsApi.saveBranding).mockRejectedValueOnce(
			new ApiError('Nope', 400, {
				data: {
					success: false,
					error: 'Nope',
					field: 'custom_css',
					fields: [{ field: 'custom_css', message: 'Nope' }]
				}
			})
		);
		const user = userEvent.setup();
		render(AppearanceTab);
		await vi.waitFor(() =>
			expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull()
		);
		await fireEvent.input(document.getElementById('custom-css-control') as HTMLTextAreaElement, {
			target: { value: 'body { color: red; }' }
		});
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() => expect(document.getElementById('custom-css-error')?.textContent).toBe('Nope'));
		// The save bar says why nothing was saved
		expect(screen.getByRole('region', { name: 'Unsaved changes' })).toHaveTextContent(
			'Not saved: settings.appearance.refused_summary'
		);
	}, 20_000);
});

describe('import', () => {
	test('a file that is no JSON is refused in plain words, not with the parser message (L419)', async () => {
		render(AppearanceTab);
		await vi.waitFor(() =>
			expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull()
		);
		const picker = document.getElementById('branding-import-input') as HTMLInputElement;
		const file = new File(['not json {'], 'theme.json', { type: 'application/json' });
		Object.defineProperty(picker, 'files', { value: [file], writable: true, configurable: true });
		await fireEvent.change(picker);
		await vi.waitFor(() => expect(screen.getByText('settings.appearance.refused_theme_file')).toBeTruthy());
		expect(document.body.textContent).not.toMatch(/JSON|Unexpected token/);
	}, 20_000);
});
