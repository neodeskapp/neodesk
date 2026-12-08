/**
 * Top bar: desktop shows Search, Notifications and Quick support (no
 * breadcrumb, no chat button, no Help or Account since those live on the
 * rail). Tablet drawer adds the menu button, brand mark, Help and Account;
 * phone shows the entry sheet trigger and icon actions.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { session } from '../../../src/lib/state/session.svelte.ts';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));
vi.setConfig({ testTimeout: 60_000 });

afterEach(() => {
	cleanup();
	session.permissions = [];
});

describe('Topbar', () => {
	test('desktop has search and Quick support, with no breadcrumb and no rail-footer duplicates', async () => {
		session.permissions = ['device.connect'];
		const Topbar = (await import('../../../src/lib/shell/Topbar.svelte')).default;
		render(Topbar, {
			currentEntry: 'Devices',
			drawer: false,
			phone: false,
			drawerOpen: false,
			sidebarId: 'sb',
			helpOpen: false,
			helpId: 'help',
			ondrawer: () => {},
			onsearch: () => {},
			onhelp: () => {}
		});
		expect(screen.queryByRole('group', { name: /breadcrumb/i })).toBeNull();
		expect(screen.getByRole('button', { name: /search\.placeholder/ })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: /onboard\.support\.button/ })).toBeInTheDocument();
		// Help lives at the bottom of the left rail on desktop
		expect(screen.queryByRole('button', { name: 'nav.help' })).toBeNull();
	});

	test('phone shows the entry sheet button with the current entry name and icon actions', async () => {
		session.permissions = ['device.connect'];
		const Topbar = (await import('../../../src/lib/shell/Topbar.svelte')).default;
		render(Topbar, {
			currentEntry: 'Devices',
			drawer: true,
			phone: true,
			drawerOpen: false,
			sidebarId: 'sb',
			helpOpen: false,
			helpId: 'help',
			ondrawer: () => {},
			onsearch: () => {},
			onhelp: () => {}
		});
		const trigger = screen.getByRole('button', { name: /Devices/ });
		expect(trigger).toHaveAttribute('aria-controls', 'sb');
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.getByRole('button', { name: 'search.title' })).toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'onboard.support.button' })).toBeInTheDocument();
	});
});
