/**
 * Settings › Branding, the logo and the desktop clients
 * (console/branding/storage.md): the clients' logo has no row of its own,
 * so the logo row removes it too. When the logo was a picture and is none
 * any more, the save clears the clients' logo; a save that leaves the logo
 * alone, or gives it a new picture, does not.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { BrandingAnswer } from '../../../src/lib/api/settings.ts';
import type { ClientBranding } from '../../../src/lib/api/clientBranding.ts';

const answer = (over: Partial<BrandingAnswer['data']> = {}): BrandingAnswer => ({
	data: {
		app_name: 'Nordlicht IT',
		logo_type: 'image',
		logo_url: '/uploads/logo-0000000000000001.png',
		login_promo_mode: 'classic',
		colors: { accent_blue: '#c2410c' },
		show_powered_by: 'true',
		agent_show_powered_by: 'true',
		...over
	},
	readability: null,
	mode: 'custom',
	can_hide_powered_by: false
});

const STORED_ICON = { mime: 'image/png', data_base64: 'aWNvbg==' };
const client = (over: Partial<ClientBranding> = {}): ClientBranding => ({
	company_name: 'Nordlicht IT',
	support_contact: '',
	phone: '',
	email: '',
	website: '',
	accent_color: '#c2410c',
	logo: { mime: 'image/png', data_base64: 'b2xk', url: '' },
	icon: STORED_ICON,
	revision: '1764115200000',
	...over
});

vi.mock('#lib/api/settings.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/settings.ts')>()),
	getBranding: vi.fn(async () => answer()),
	listBackgrounds: vi.fn(async () => []),
	listLocalFonts: vi.fn(async () => []),
	listProfiles: vi.fn(async () => []),
	listThemes: vi.fn(async () => []),
	saveBranding: vi.fn(async (body: Record<string, unknown>) => ({
		data: body,
		readability: null,
		mode: 'custom',
		can_hide_powered_by: false
	})),
	uploadLogo: vi.fn(async (_file: File, target = 'logo_url') => `/uploads/${target}-new.png`)
}));
vi.mock('#lib/api/clientBranding.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/clientBranding.ts')>()),
	getClientBranding: vi.fn(async () => client()),
	saveClientBranding: vi.fn(async (b: Record<string, unknown>) => ({ ...b, revision: '1764115300000' }))
}));

import * as settingsApi from '../../../src/lib/api/settings.ts';
import * as clientApi from '../../../src/lib/api/clientBranding.ts';
import BrandingTab from '../../../src/lib/settings/tabs/BrandingTab.svelte';
import { session } from '../../../src/lib/state/session.svelte.ts';

beforeEach(() => {
	session.isSuperAdmin = true;
	vi.mocked(settingsApi.getBranding).mockImplementation(async () => answer());
	vi.mocked(clientApi.getClientBranding).mockImplementation(async () => client());
	vi.mocked(settingsApi.saveBranding).mockClear();
	vi.mocked(settingsApi.uploadLogo).mockClear();
	vi.mocked(clientApi.saveClientBranding).mockClear();
});

afterEach(() => {
	cleanup();
	session.isSuperAdmin = false;
});

async function loaded() {
	render(BrandingTab);
	await vi.waitFor(() => expect(document.querySelector('.branding-form[aria-busy="false"]')).not.toBeNull());
	await screen.findByLabelText('client_branding.support_contact');
	await vi.waitFor(() => expect(screen.getByLabelText('branding.app_name')).toHaveValue('Nordlicht IT'));
}

const save = async (user: ReturnType<typeof userEvent.setup>) => {
	await user.click(screen.getByRole('button', { name: 'Save changes' }));
	await vi.waitFor(() => expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull());
};
const sentToClient = (call = 0) =>
	vi.mocked(clientApi.saveClientBranding).mock.calls[call]![0] as unknown as Record<string, unknown>;
const address = () => screen.getByLabelText('branding.logo_image_url');

describe("the clients' logo goes with the console's", () => {
	test("NeoDesk's own logo again: the clients lose theirs", async () => {
		const user = userEvent.setup();
		await loaded();
		await user.click(screen.getByRole('radio', { name: 'branding.logo_type_default' }));
		await save(user);
		expect(vi.mocked(settingsApi.saveBranding).mock.calls[0]![0]).toMatchObject({ logo_type: 'default' });
		expect(sentToClient()).toMatchObject({ clear_logo: true });
		expect(sentToClient()).not.toHaveProperty('logo');
		// The icon is another picture and stays
		expect(sentToClient()).toMatchObject({ icon: STORED_ICON });
		expect(sentToClient()).not.toHaveProperty('clear_icon');
	}, 20_000);

	test('another picture in its place is no removal', async () => {
		const user = userEvent.setup();
		await loaded();
		await user.clear(address());
		const picker = screen.getByLabelText('branding.logo_image_upload', {
			selector: 'input[type=file]'
		}) as HTMLInputElement;
		Object.defineProperty(picker, 'files', {
			value: [new File(['png!'], 'logo.png', { type: 'image/png' })],
			writable: true,
			configurable: true
		});
		await fireEvent.change(picker);
		await save(user);
		expect(sentToClient()).toMatchObject({ logo: { mime: 'image/png', data_base64: btoa('png!') } });
		expect(sentToClient()).not.toHaveProperty('clear_logo');
	}, 20_000);

	test('a save that leaves the logo alone sends the clients their logo back', async () => {
		const user = userEvent.setup();
		await loaded();
		await user.type(screen.getByLabelText('client_branding.phone'), '+49 40 5555');
		await save(user);
		expect(sentToClient()).toMatchObject({ logo: { mime: 'image/png', data_base64: 'b2xk' } });
		expect(sentToClient()).not.toHaveProperty('clear_logo');
	}, 20_000);

	test('clients without a logo are not saved for it', async () => {
		const user = userEvent.setup();
		vi.mocked(clientApi.getClientBranding).mockImplementation(async () => client({ logo: null }));
		await loaded();
		await user.click(screen.getByRole('radio', { name: 'branding.logo_type_default' }));
		await save(user);
		expect(settingsApi.saveBranding).toHaveBeenCalledTimes(1);
		expect(clientApi.saveClientBranding).not.toHaveBeenCalled();
	}, 20_000);

	test('a logo that was no picture before leaves the clients theirs', async () => {
		const user = userEvent.setup();
		vi.mocked(settingsApi.getBranding).mockImplementation(async () =>
			answer({ logo_type: 'text', logo_text: 'Nordlicht', logo_url: '' })
		);
		await loaded();
		await user.click(screen.getByRole('radio', { name: 'branding.logo_type_default' }));
		await save(user);
		expect(settingsApi.saveBranding).toHaveBeenCalledTimes(1);
		expect(clientApi.saveClientBranding).not.toHaveBeenCalled();
	}, 20_000);

	test('a removal the clients did not get stays unsaved, and the next Save sends it', async () => {
		const user = userEvent.setup();
		vi.mocked(clientApi.saveClientBranding).mockImplementationOnce(async () => {
			throw new Error('502');
		});
		await loaded();
		await user.click(screen.getByRole('radio', { name: 'branding.logo_type_default' }));
		await user.click(screen.getByRole('button', { name: 'Save changes' }));
		await vi.waitFor(() => expect(clientApi.saveClientBranding).toHaveBeenCalledTimes(1));
		const bar = await screen.findByRole('region', { name: 'Unsaved changes' });
		await vi.waitFor(() => expect(bar).toHaveTextContent('client_branding.logo'));
		await save(user);
		expect(clientApi.saveClientBranding).toHaveBeenCalledTimes(2);
		expect(sentToClient(1)).toMatchObject({ clear_logo: true });
		// The appearance is not sent a second time
		expect(settingsApi.saveBranding).toHaveBeenCalledTimes(1);
	}, 20_000);
});
