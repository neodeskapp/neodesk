import { render, screen, cleanup } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import adminNav from '../../fixtures/nav-admin.json';
import type { NavArea } from '../../../src/lib/api/console.ts';
import { buildNavModel, pageKey } from '../../../src/lib/shell/nav-model.ts';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));

const nav = adminNav as NavArea[];

beforeEach(() => {
	localStorage.clear();
	sessionStorage.clear();
	document.documentElement.dir = 'ltr';
});
afterEach(() => cleanup());

async function setup(path = '/devices', search = '', props: Record<string, unknown> = {}) {
	const Sidebar = (await import('../../../src/lib/shell/Sidebar.svelte')).default;
	const model = buildNavModel(nav, pageKey(path, search));
	const view = render(Sidebar, { id: 'sb', model, drawer: false, phone: false, branding: null, ...props });
	return { view, model };
}

describe('Sidebar (flat entry list & Settings side list)', () => {
	test('renders one flat list for the active area with no groups, chevrons, Show more or resize handle', async () => {
		await setup('/devices');
		const current = screen.getByRole('link', { name: 'Devices' });
		expect(current).toHaveAttribute('aria-current', 'page');
		expect(current).toHaveAttribute('href', '/app/devices');
		expect(screen.getByRole('link', { name: 'Home' })).not.toHaveAttribute('aria-current');
		expect(screen.getByRole('link', { name: 'Requests' })).toHaveAttribute('href', '/app/help-requests');
		expect(screen.getByRole('link', { name: 'Chat' })).toHaveAttribute('href', '/app/chat');
		expect(screen.getByRole('link', { name: 'Sessions' })).toHaveAttribute('href', '/app/remote/sessions');
		// No resize separator, no Show more buttons
		expect(screen.queryByRole('separator')).toBeNull();
		expect(screen.queryByRole('button', { name: /more/i })).toBeNull();
	});

	test('Settings area shows its nine sections with Settings as the header', async () => {
		await setup('/settings', '?tab=ldap');
		expect(screen.getByText('Settings')).toBeInTheDocument();
		expect(screen.getByRole('link', { name: 'Sign-in' })).toHaveAttribute('aria-current', 'page');
		expect(screen.getByRole('link', { name: 'Server' })).not.toHaveAttribute('aria-current');
		expect(screen.getByRole('link', { name: 'Backup and updates' })).toHaveAttribute(
			'href',
			'/app/server/backups'
		);
		expect(screen.getByRole('link', { name: 'Integrations' })).toHaveAttribute(
			'href',
			'/app/settings?tab=meshcentral'
		);
	});

	test('Manage area shows flat entries starting with Install', async () => {
		await setup('/fleet');
		expect(screen.getByRole('link', { name: 'Install' })).toHaveAttribute(
			'href',
			'/app/devices/add?tab=invites'
		);
		expect(screen.getByRole('link', { name: 'Rules' })).toHaveAttribute('aria-current', 'page');
		expect(screen.getByRole('link', { name: 'Monitoring' })).toHaveAttribute('href', '/app/inventory');
		expect(screen.getByRole('link', { name: 'Reports and log' })).toHaveAttribute('href', '/app/reports');
		expect(screen.getByRole('link', { name: 'Billing' })).toHaveAttribute(
			'href',
			'/app/billing?tab=packages'
		);
	});

	test('counts show on Devices and Chat with accessible sentences for screen readers', async () => {
		const { live } = await import('../../../src/lib/shell/live-events.svelte.ts');
		const { chat } = await import('../../../src/lib/chat/client.svelte.ts');
		live.registrations = 10;
		chat.summary = { support: { unread_conversations: 3 } } as typeof chat.summary;
		try {
			await setup('/devices');
			const devices = screen.getByRole('link', { name: /Devices/ });
			expect(devices).toHaveAccessibleName('Devices 10 waiting');
			expect(devices.querySelector('.nav-count [aria-hidden="true"]')).toHaveTextContent(/^10$/);
			const chatLink = screen.getByRole('link', { name: /^Chat/ });
			expect(chatLink).toHaveAccessibleName('Chat chat.unread_count');
			expect(chatLink.querySelector('.nav-count [aria-hidden="true"]')).toHaveTextContent(/^3$/);
			expect(screen.getByRole('link', { name: 'Home' }).querySelector('.nav-count')).toBeNull();
		} finally {
			live.registrations = null;
			chat.summary = {};
		}
	});

	test('the NeoDesk logo links to the project beside the version, unless branding turns it off', async () => {
		const { session } = await import('../../../src/lib/state/session.svelte.ts');
		session.appVersion = '4.0.0';
		const { view } = await setup('/devices');
		const powered = screen.getByRole('link', { name: 'branding.powered_by NeoDesk' });
		expect(powered.querySelector('svg.brand-logo-full')).not.toBeNull();
		expect(powered).toHaveAttribute('href', 'https://github.com/neodeskapp/neodesk');
		expect(powered).toHaveAttribute('target', '_blank');
		expect(powered).toHaveAttribute('rel', 'noopener noreferrer');
		expect(view.container.querySelector('.area-nav-foot .powered-version')).toHaveTextContent('4.0.0');
		cleanup();
		const off = await setup('/devices', '', { branding: { showPoweredBy: false, footerText: '' } });
		expect(screen.queryByRole('link', { name: 'branding.powered_by NeoDesk' })).toBeNull();
		expect(off.view.container.querySelector('.powered-version')).toBeNull();
	});

	test('drawer and phone sheet: closed is inert; open is a modal dialog with extra links on phone', async () => {
		const { view } = await setup('/devices', '', { drawer: true, phone: true, open: false });
		const root = view.container.querySelector<HTMLElement>('.shell-sidebar')!;
		const inert = () =>
			root.hasAttribute('inert') || (root as HTMLElement & { inert?: boolean }).inert === true;
		expect(inert()).toBe(true);
		expect(root.classList.contains('is-sheet')).toBe(true);
		await view.rerender({ open: true });
		expect(inert()).toBe(false);
		expect(root).toHaveAttribute('role', 'dialog');
		expect(root).toHaveAttribute('aria-modal', 'true');
		expect(screen.getByRole('link', { name: 'account.title' })).toHaveAttribute('href', '/app/account');
		expect(screen.getByRole('button', { name: 'nav.help' })).toBeInTheDocument();
	});
});
