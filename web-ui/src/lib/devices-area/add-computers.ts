/**
 * Devices › Add computers (/devices/add) without a DOM: its tabs, which
 * ones an account gets, and which one ?tab= opens. Each tab asks what its
 * page asked before it moved here (/tokens, /pairing, /agents, /keys).
 * The old tab ids agents and receiver lead to companion and silent-install
 * (lib/redirects.ts).
 * Tested in tests/unit/devices-area/devices-add.test.ts.
 */

import { isAdminRole } from '#lib/clients/companion.ts';

export const ADD_TABS = [
	'invites',
	'tokens',
	'pairing',
	'companion',
	'silent-install',
	'server',
	'manual'
] as const;
export type AddTab = (typeof ADD_TABS)[number];

/** The tab's name */
export const ADD_TAB_TITLE: Readonly<Record<AddTab, string>> = {
	invites: 'devices_add.tab_invites',
	tokens: 'nav.tokens',
	pairing: 'nav.pairing',
	companion: 'nav.companion',
	'silent-install': 'silent_install.tab',
	server: 'headless.add_tab',
	manual: 'devices_add.tab_manual'
};

/** The sentence under the page title for each tab */
export const ADD_TAB_DESC: Readonly<Record<AddTab, string>> = {
	invites: 'devices_add.invites_desc',
	tokens: 'tokens.page_description',
	pairing: 'pairing.subtitle',
	companion: 'companion.page_description',
	'silent-install': 'silent_install.page_description',
	server: 'headless.add_description',
	manual: 'keys.page_description'
};

export interface AddTabContext {
	can: (permission: string) => boolean;
	role: string | null | undefined;
}

const NEEDS: Readonly<Record<AddTab, (c: AddTabContext) => boolean>> = {
	// Add a computer and its invites
	invites: (c) => c.can('enrollment.approve'),
	tokens: (c) => c.can('enrollment.manage'),
	pairing: (c) => c.can('enrollment.approve'),
	// requireAdmin on the server
	companion: (c) => isAdminRole(c.role),
	// The download names a device token: what Device tokens asks
	'silent-install': (c) => c.can('enrollment.manage'),
	// A server without a desktop joins with an invite link (A282)
	server: (c) => c.can('enrollment.approve'),
	// The values a client needs, for the accounts that let computers join
	// (the page's check in the server's navigation); Home's Client setup
	// shows them to everyone
	manual: (c) => c.can('enrollment.manage') || c.can('enrollment.approve')
};

/** The tabs this account gets, in order */
export function addTabs(ctx: AddTabContext): AddTab[] {
	return ADD_TABS.filter((tab) => NEEDS[tab](ctx));
}

/** The tab ids before the app rename (2026-11-29) */
const OLD_TABS: Readonly<Record<string, AddTab>> = { agents: 'companion', receiver: 'silent-install' };

/** ?tab= as one of the account's tabs (any letter case, old ids too); anything else is the first */
export function pickAddTab(raw: string | null | undefined, tabs: readonly AddTab[]): AddTab {
	const lower = String(raw ?? '').toLowerCase();
	const name = OLD_TABS[lower] ?? lower;
	return tabs.find((tab) => tab === name) ?? tabs[0] ?? 'manual';
}
