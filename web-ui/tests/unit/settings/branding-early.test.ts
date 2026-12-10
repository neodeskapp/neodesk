/**
 * Settings › Branding before its two parts have loaded: the appearance
 * (GET /api/settings/branding) and the client app's fields
 * (GET /api/client-branding) arrive on their own. Loading puts the stored
 * values in place of what the form holds, so a field takes no typing until
 * its part is there; after a failed load it stays that way, as a save
 * would send the form's empty defaults or leave the client fields out.
 */
import { cleanup, render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { ClientBranding } from '../../../src/lib/api/clientBranding.ts';
import type { BrandingAnswer } from '../../../src/lib/api/settings.ts';

const answer = (): BrandingAnswer => ({
	data: {
		app_name: 'Nordlicht IT',
		logo_type: 'default',
		login_promo_mode: 'classic',
		colors: { accent_blue: '#c2410c' },
		show_powered_by: 'true',
		agent_show_powered_by: 'true'
	},
	readability: null,
	mode: 'custom',
	can_hide_powered_by: false
});

const client = (): ClientBranding =>
	({
		company_name: 'Nordlicht IT',
		support_contact: 'Ask for Jule',
		phone: '',
		email: '',
		website: '',
		accent_color: '#c2410c',
		logo: null,
		revision: '1764115200000'
	}) as ClientBranding;

vi.mock('#lib/api/settings.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/settings.ts')>()),
	getBranding: vi.fn(),
	listBackgrounds: vi.fn(async () => []),
	listLocalFonts: vi.fn(async () => []),
	listProfiles: vi.fn(async () => []),
	listThemes: vi.fn(async () => []),
	saveBranding: vi.fn(async (body: Record<string, unknown>) => ({
		data: body,
		readability: null,
		mode: body.branding_mode ?? 'custom',
		can_hide_powered_by: false
	}))
}));
vi.mock('#lib/api/clientBranding.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/clientBranding.ts')>()),
	getClientBranding: vi.fn(),
	saveClientBranding: vi.fn(async (b: Record<string, unknown>) => ({ ...b, revision: '1764115300000' }))
}));

import * as settingsApi from '../../../src/lib/api/settings.ts';
import * as clientApi from '../../../src/lib/api/clientBranding.ts';
import AppearanceTab from '../../../src/lib/settings/tabs/AppearanceTab.svelte';
import BrandingTab from '../../../src/lib/settings/tabs/BrandingTab.svelte';
import { session } from '../../../src/lib/state/session.svelte.ts';

/** A call that answers when the test says so */
function held<T>() {
	let resolve!: (value: T) => void;
	let reject!: (err: Error) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

beforeEach(() => {
	session.isSuperAdmin = true;
	vi.mocked(settingsApi.getBranding).mockImplementation(async () => answer());
	vi.mocked(clientApi.getClientBranding).mockImplementation(async () => client());
	vi.mocked(settingsApi.saveBranding).mockClear();
	vi.mocked(clientApi.saveClientBranding).mockClear();
});

afterEach(() => {
	cleanup();
	session.isSuperAdmin = false;
});

const shown = (el: Element) => !el.closest('[hidden]');
const form = () => document.querySelector<HTMLFieldSetElement>('fieldset.branding-form')!;

describe('the client app fields', () => {
	test('take no typing before their values have loaded, and keep what is typed after', async () => {
		const user = userEvent.setup();
		const load = held<ClientBranding>();
		vi.mocked(clientApi.getClientBranding).mockImplementation(() => load.promise);
		render(BrandingTab);
		// The appearance is there and says custom, so the fields show: the client part still loads
		const support = await screen.findByLabelText('client_branding.support_contact');
		await vi.waitFor(() => expect(shown(support)).toBe(true));
		const fields = ['support_contact', 'phone', 'email', 'website'].map((f) =>
			screen.getByLabelText(`client_branding.${f}`)
		);
		for (const field of fields) expect(field).toBeDisabled();
		await user.type(support, 'Hotline 0431');
		expect(support).toHaveValue('');
		expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull();

		load.resolve(client());
		await vi.waitFor(() => expect(support).toBeEnabled());
		for (const field of fields) expect(field).toBeEnabled();
		expect(support).toHaveValue('Ask for Jule');

		await user.clear(support);
		await user.type(support, 'Hotline 0431');
		expect(screen.getByRole('region', { name: 'Unsaved changes' })).toHaveTextContent('Hotline 0431');
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() => expect(clientApi.saveClientBranding).toHaveBeenCalledTimes(1));
		expect(vi.mocked(clientApi.saveClientBranding).mock.calls[0]![0]).toMatchObject({
			support_contact: 'Hotline 0431'
		});
	}, 20_000);

	test('stay closed after a failed load, and open when the retry works', async () => {
		const user = userEvent.setup();
		vi.mocked(clientApi.getClientBranding).mockImplementationOnce(async () => {
			throw new Error('502');
		});
		render(BrandingTab);
		const support = await screen.findByLabelText('client_branding.support_contact');
		const group = document.getElementById('client-app')!.closest('section, .settings-group') as HTMLElement;
		const retry = await within(group ?? document.body).findByRole('button', { name: /retry|again/i });
		expect(support).toBeDisabled();
		// Nothing typed here could be saved: the save would leave the client app out
		await user.type(support, 'Hotline 0431');
		expect(support).toHaveValue('');
		expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull();

		await user.click(retry);
		await vi.waitFor(() => expect(support).toBeEnabled());
		expect(support).toHaveValue('Ask for Jule');
	}, 20_000);
});

describe('the appearance fields', () => {
	test('the Branding tab takes no change before the appearance has loaded', async () => {
		const user = userEvent.setup();
		const load = held<BrandingAnswer>();
		vi.mocked(settingsApi.getBranding).mockImplementation(() => load.promise);
		render(BrandingTab);
		const custom = await screen.findByRole('radio', { name: 'branding.mode_custom' });
		expect(form()).toBeDisabled();
		expect(custom).toBeDisabled();
		// Before the answer the form holds NeoDesk mode: a click must not switch it
		await user.click(custom);
		expect(custom).not.toBeChecked();
		expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull();

		load.resolve(answer());
		await vi.waitFor(() => expect(form()).toBeEnabled());
		expect(custom).toBeChecked();
		expect(screen.getByLabelText('branding.app_name')).toHaveValue('Nordlicht IT');
		expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull();
	}, 20_000);

	test('the Branding tab stays closed when the appearance cannot be loaded', async () => {
		vi.mocked(settingsApi.getBranding).mockImplementation(async () => {
			throw new Error('unreachable');
		});
		render(BrandingTab);
		await screen.findByText('unreachable');
		// Its fields hold the defaults: a save would put them in place of the stored branding
		expect(form()).toBeDisabled();
		expect(screen.getByRole('radio', { name: 'branding.mode_custom' })).toBeDisabled();
	}, 20_000);

	test('the Appearance tab takes no change before the appearance has loaded', async () => {
		const load = held<BrandingAnswer>();
		vi.mocked(settingsApi.getBranding).mockImplementation(() => load.promise);
		render(AppearanceTab);
		await vi.waitFor(() => expect(form()).not.toBeNull());
		expect(form()).toBeDisabled();
		load.resolve(answer());
		await vi.waitFor(() => expect(form()).toBeEnabled());
	}, 20_000);
});

describe('the form', () => {
	// Chromium loses the box of a row when a node inside a group's rows is
	// removed in the frame in which another child of the same fieldset gets
	// display: none (BrandingTab.svelte; e2e/settings.spec.ts walks it in a
	// browser). So nothing that is shown and hidden, and no group, is a child
	// of the fieldset itself.
	test.each([
		['Branding', BrandingTab],
		['Appearance', AppearanceTab]
	])(
		'of the %s tab keeps its groups in a block inside the fieldset',
		async (_name, tab) => {
			render(tab);
			await vi.waitFor(() => expect(form()).toBeEnabled());
			const children = [...form().children];
			expect(children.map((el) => el.tagName)).toEqual(['LEGEND', 'DIV']);
			expect(children[1]).not.toHaveAttribute('hidden');
			expect(form().querySelectorAll(':scope > div > .settings-group').length).toBeGreaterThan(0);
		},
		20_000
	);
});
