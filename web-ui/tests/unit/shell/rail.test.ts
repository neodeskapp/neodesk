import { render, screen, cleanup } from '@testing-library/svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import adminNav from '../../fixtures/nav-admin.json';
import type { NavArea } from '../../../src/lib/api/console.ts';
import { buildNavModel, pageKey } from '../../../src/lib/shell/nav-model.ts';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));

const nav = adminNav as NavArea[];

afterEach(() => cleanup());

describe('Rail', () => {
	test('shows Support, Manage and Settings with the active area marked', async () => {
		const Rail = (await import('../../../src/lib/shell/Rail.svelte')).default;
		const model = buildNavModel(nav, pageKey('/fleet'));
		render(Rail, { model, branding: null, helpOpen: false, helpId: 'help', onhelp: () => {} });

		expect(screen.getByRole('link', { name: 'Support' })).not.toHaveAttribute('aria-current');
		expect(screen.getByRole('link', { name: 'Manage' })).toHaveAttribute('aria-current', 'true');
		expect(screen.getByRole('link', { name: 'Settings' })).not.toHaveAttribute('aria-current');
		expect(screen.getByRole('button', { name: 'nav.help' })).toBeInTheDocument();
	});

	test('hides area buttons when the account has only one area', async () => {
		const Rail = (await import('../../../src/lib/shell/Rail.svelte')).default;
		const model = buildNavModel([nav[0]!], pageKey('/devices'));
		render(Rail, { model, branding: null, helpOpen: false, helpId: 'help', onhelp: () => {} });

		expect(screen.queryByRole('link', { name: 'Support' })).toBeNull();
		expect(screen.queryByRole('navigation')).toBeNull();
		// Brand link and Help stay in the rail
		expect(screen.getByRole('link', { name: 'NeoDesk' })).toHaveAttribute('href', '/app');
		expect(screen.getByRole('button', { name: 'nav.help' })).toBeInTheDocument();
	});
});
