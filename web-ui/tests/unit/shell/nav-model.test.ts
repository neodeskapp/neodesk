import { describe, expect, test } from 'vitest';
import adminNav from '../../fixtures/nav-admin.json';
import viewerNav from '../../fixtures/nav-viewer.json';
import type { NavArea } from '../../../src/lib/api/console.ts';
import {
	allNavPages,
	buildNavModel,
	documentTitle,
	hasSecondTabRow,
	isDetailPath,
	pageHeadingOf,
	pageKey,
	searchPages
} from '../../../src/lib/shell/nav-model.ts';

const admin = adminNav as NavArea[];
const viewer = viewerNav as NavArea[];
/** An account that manages joining and approves nothing: Install with Device tokens, Silent install and Manual setup */
const joinManager: NavArea[] = admin
	.filter((a) => a.id === 'manage')
	.map((a) => ({
		...a,
		entries: a.entries
			.filter((e) => e.id === 'install')
			.map((e) => ({
				...e,
				href: '/devices/add?tab=tokens',
				tabs: e.tabs.filter((t) =>
					['devices-add:tokens', 'devices-add:silent-install', 'devices-add:manual'].includes(t.page)
				)
			}))
	}));

describe('pageKey (all current routes and redirecting old addresses)', () => {
	test.each([
		['/', '', 'dashboard'],
		['/', '?activateAgent=1', 'devices-add:pairing'],
		['/devices', '?open=900100001', 'devices'],
		['/devices/900100001', '', 'devices'],
		['/registrations', '', 'registrations'],
		['/address-books', '', 'address-books'],
		['/sites', '', 'sites'],
		['/help-requests', '', 'help-requests'],
		['/help-requests/feedback', '', 'quick-support-feedback'],
		['/tickets', '', 'tickets'],
		['/chat', '', 'chat'],
		['/remote/sessions', '', 'remote'],
		['/remote/session/900100001', '', 'remote'],
		['/recordings', '', 'recordings'],
		// Install tabs & old redirect addresses
		['/devices/add', '', 'devices-add'],
		['/devices/add', '?tab=invites', 'devices-add:invites'],
		['/devices/add', '?tab=tokens', 'devices-add:tokens'],
		['/devices/add', '?tab=pairing', 'devices-add:pairing'],
		['/devices/add', '?tab=companion', 'devices-add:companion'],
		['/devices/add', '?tab=agents', 'devices-add:companion'],
		['/devices/add', '?tab=silent-install', 'devices-add:silent-install'],
		['/devices/add', '?tab=receiver', 'devices-add:silent-install'],
		['/devices/add', '?tab=server', 'devices-add:server'],
		['/devices/add', '?tab=manual', 'devices-add:manual'],
		['/keys', '', 'devices-add:manual'],
		['/tokens', '', 'devices-add:tokens'],
		['/pairing', '', 'devices-add:pairing'],
		['/agents', '', 'devices-add:companion'],
		['/generator', '', 'devices-add:companion'],
		// People, rules, monitoring
		['/users', '', 'users'],
		['/users/7', '', 'users'],
		['/organizations', '', 'organizations'],
		['/organizations/2', '', 'organizations'],
		['/permissions', '', 'permissions'],
		['/policies', '', 'policies'],
		['/automation', '', 'automation'],
		['/resource-control', '', 'resource-control'],
		['/dataguard', '', 'dataguard'],
		['/attestation', '', 'attestation'],
		['/fleet', '', 'fleet'],
		['/inventory', '', 'inventory'],
		['/network', '', 'network'],
		['/toolkit', '', 'toolkit'],
		['/security-checks', '', 'security-checks'],
		['/security-checks', '?tab=hardening', 'security-checks'],
		['/activity', '', 'activity'],
		// Reports, audit log & old audit redirects
		['/reports', '', 'reports'],
		['/security-audit', '', 'security-audit:audit'],
		['/security-audit', '?tab=audit', 'security-audit:audit'],
		['/security-audit', '?tab=events', 'security-audit:events'],
		['/security-audit', '?tab=forwarding', 'security-audit:forwarding'],
		['/security-audit', '?tab=overview', 'security-checks'],
		['/security-audit', '?tab=hardening', 'security-checks'],
		['/security-audit', '?tab=vulnerabilities', 'security-checks'],
		['/security-audit', '?tab=sessions', 'account'],
		// Billing & old commercialization redirect
		['/billing', '', 'billing:packages'],
		['/billing', '?tab=packages', 'billing:packages'],
		['/billing', '?tab=sessions', 'billing:sessions'],
		['/billing', '?tab=reports', 'billing:reports'],
		['/commercialization', '', 'billing:packages'],
		['/commercialization', '?tab=sessions', 'billing:sessions'],
		['/commercialization', '?tab=reports', 'billing:reports'],
		// Settings, server pages & old redirects
		['/settings', '', 'settings:general'],
		['/settings', '?tab=auth', 'settings:auth'],
		['/settings', '?tab=ldap', 'settings:ldap'],
		['/settings', '?tab=sso', 'settings:sso'],
		['/settings', '?tab=joining', 'settings:joining'],
		['/settings', '?tab=brand', 'settings:brand'],
		['/settings', '?tab=branding', 'settings:branding'],
		['/settings', '?tab=email', 'settings:email'],
		['/settings', '?tab=time', 'settings:time'],
		['/settings', '?tab=meshcentral', 'settings:meshcentral'],
		['/settings', '?tab=quicksupport', 'settings:quicksupport'],
		['/settings', '?tab=recordings', 'settings:recordings'],
		['/settings', '?tab=integrations', 'settings:integrations'],
		['/settings', '?tab=device-fields', 'settings:device-fields'],
		['/settings', '?tab=backup', 'server-backups'],
		['/settings', '?tab=updates', 'server-updates'],
		['/settings', '?tab=advanced', 'server-config-files'],
		['/client-branding', '', 'settings:brand'],
		['/settings/wazuh', '', 'settings:wazuh'],
		['/settings/wazuh/alerts', '', 'settings:wazuh'],
		['/server-management', '', 'server-management:overview'],
		['/server-management', '?tab=files', 'server-management:overview'],
		['/server-management', '?tab=services', 'server-management:overview'],
		['/server/backups', '', 'server-backups'],
		['/server/updates', '', 'server-updates'],
		['/server/config-files', '?x=1', 'server-config-files'],
		['/server-attestation', '', 'server-attestation'],
		['/scaling', '', 'scaling'],
		['/languages', '', 'languages'],
		['/cdap', '', 'cdap'],
		['/cdap/devices/1', '', 'cdap'],
		['/cdap-studio', '', 'cdap-studio'],
		['/api-tokens', '', 'account']
	])('%s%s -> %s', (path, search, key) => {
		expect(pageKey(path, search)).toBe(key);
	});
});

describe('isDetailPath', () => {
	test('marks detail and sub-pages while leaving top-level tab routes alone', () => {
		expect(isDetailPath('/users/42')).toBe(true);
		expect(isDetailPath('/organizations/3')).toBe(true);
		expect(isDetailPath('/cdap/devices/dev-1')).toBe(true);
		expect(isDetailPath('/remote/session/900100001')).toBe(true);
		expect(isDetailPath('/authorize-device/abc')).toBe(true);
		expect(isDetailPath('/settings/wazuh/alerts')).toBe(true);
		// An organization's policies keep their own heading ("Policies: Fernhill IT")
		expect(isDetailPath('/policies/org-1')).toBe(true);

		expect(isDetailPath('/devices/add')).toBe(false);
		expect(isDetailPath('/help-requests/feedback')).toBe(false);
		expect(isDetailPath('/remote/sessions')).toBe(false);
		expect(isDetailPath('/server/backups')).toBe(false);
		expect(isDetailPath('/settings/wazuh')).toBe(false);
		expect(isDetailPath('/users')).toBe(false);
		expect(isDetailPath('/policies')).toBe(false);
		// The device list's other address is the list, not a device
		expect(isDetailPath('/cdap/devices')).toBe(false);
	});
});

describe('buildNavModel', () => {
	test('resolves active area, entry and tab across Support, Manage and Settings', () => {
		const m = buildNavModel(admin, pageKey('/settings', '?tab=ldap'));
		expect(m.activeArea?.id).toBe('settings');
		expect(m.activeEntry?.id).toBe('signin');
		expect(m.activeTab?.href).toBe('/settings?tab=ldap');
		expect(m.isSettings).toBe(true);
		expect(m.showAreaRail).toBe(true);
		expect(m.showEntryHead).toBe(true);
		expect(m.showEntryTabs).toBe(true);
		expect(m.areas.filter((a) => a.active)).toHaveLength(1);
	});

	test('bare /devices/add marks the first visible Install tab for each role', () => {
		const adminModel = buildNavModel(admin, pageKey('/devices/add'));
		expect(adminModel.activeArea?.id).toBe('manage');
		expect(adminModel.activeEntry?.id).toBe('install');
		expect(adminModel.activeTab?.page).toBe('devices-add:invites');

		const managerModel = buildNavModel(joinManager, pageKey('/devices/add'));
		expect(managerModel.activeArea?.id).toBe('manage');
		expect(managerModel.activeEntry?.id).toBe('install');
		expect(managerModel.activeTab?.page).toBe('devices-add:tokens');
	});

	test('an Install tab the account lacks marks its first tab, as the page opens it', () => {
		const m = buildNavModel(joinManager, pageKey('/devices/add', '?tab=invites'));
		expect(m.activeEntry?.id).toBe('install');
		expect(m.activeTab?.page).toBe('devices-add:tokens');
		expect(m.showEntryHead).toBe(true);
		// An admin has the tab: it stays the open one
		expect(buildNavModel(admin, pageKey('/devices/add', '?tab=invites')).activeTab?.page).toBe(
			'devices-add:invites'
		);
	});

	test('single-tab entries whose tab matches the entry name omit the shell tab header', () => {
		for (const path of ['/', '/chat', '/scaling', '/settings?tab=recordings']) {
			const [p = '', q = ''] = path.split('?');
			const m = buildNavModel(admin, pageKey(p, q));
			expect(m.activeEntry).not.toBeNull();
			expect(m.showEntryHead).toBe(false);
			expect(m.showEntryTabs).toBe(false);
		}
	});

	test('detail pages keep parent active in rail/entries but hide the entry header', () => {
		const m = buildNavModel(admin, pageKey('/users/7'), isDetailPath('/users/7'));
		expect(m.activeArea?.id).toBe('manage');
		expect(m.activeEntry?.id).toBe('people');
		expect(m.activeTab?.page).toBe('users');
		expect(m.showEntryHead).toBe(false);
	});

	test('a page outside the navigation marks nothing active and falls back shownArea to first area', () => {
		const m = buildNavModel(admin, pageKey('/account'));
		expect(m.activeArea).toBeNull();
		expect(m.activeEntry).toBeNull();
		expect(m.activeTab).toBeNull();
		expect(m.shownArea?.id).toBe('support');
		expect(m.showEntryHead).toBe(false);
	});

	test('one area hides the area rail buttons and phone bottom bar', () => {
		const singleArea: NavArea[] = [admin[0]!];
		const m = buildNavModel(singleArea, 'devices');
		expect(m.areas).toHaveLength(1);
		expect(m.showAreaRail).toBe(false);
		expect(m.activeArea?.id).toBe('support');
		expect(m.activeEntry?.id).toBe('devices');
	});

	test('identifies pages with one tab row versus two tab rows', () => {
		// One tab row (shell drives them directly)
		for (const [p, q] of [
			['/devices', ''],
			['/devices/add', '?tab=tokens'],
			['/billing', '?tab=sessions'],
			['/security-audit', '?tab=events'],
			['/settings', '?tab=auth']
		] as const) {
			const m = buildNavModel(admin, pageKey(p, q));
			expect(m.showEntryTabs).toBe(true);
			expect(hasSecondTabRow(m)).toBe(false);
		}
		// Two tab rows (internal tabs stay quieter below the shell tab row)
		for (const [p, q] of [
			['/automation', ''],
			['/dataguard', ''],
			['/fleet', ''],
			['/toolkit', ''],
			['/security-checks', ''],
			['/server-management', '?tab=files'],
			['/settings/wazuh', '']
		] as const) {
			const m = buildNavModel(admin, pageKey(p, q));
			expect(m.showEntryTabs).toBe(true);
			expect(hasSecondTabRow(m)).toBe(true);
		}
	});
});

describe('documentTitle', () => {
	test('names tab and entry, deduplicates identical names, and uses pageTitle for detail pages', () => {
		expect(documentTitle(buildNavModel(admin, 'devices'), null, 'NeoDesk')).toBe(
			'All devices - Devices - NeoDesk'
		);
		expect(documentTitle(buildNavModel(admin, 'dashboard'), null, 'NeoDesk')).toBe('Home - NeoDesk');
		expect(documentTitle(buildNavModel(admin, 'chat'), null, 'NeoDesk')).toBe('Chat - NeoDesk');
		expect(documentTitle(buildNavModel(admin, 'settings:ldap'), null, 'NeoDesk')).toBe(
			'Directory - Sign-in - NeoDesk'
		);
		expect(documentTitle(buildNavModel(admin, 'users', true), 'Clara Becker', 'NeoDesk')).toBe(
			'Clara Becker - NeoDesk'
		);
		expect(documentTitle(buildNavModel(admin, 'account'), 'Your account', 'NeoDesk')).toBe(
			'Your account - NeoDesk'
		);
	});
});

describe('searchPages & allNavPages', () => {
	test('flattens every tab with area and entry as its place', () => {
		const pages = searchPages(admin);
		const expectedCount = admin.flatMap((a) => a.entries.flatMap((e) => e.tabs)).length;
		expect(pages).toHaveLength(expectedCount);
		expect(pages.find((p) => p.href === '/settings?tab=auth')).toMatchObject({
			text: 'Sign-in',
			area: 'Settings',
			entry: 'Sign-in',
			keywords: expect.stringContaining('2fa')
		});
		expect(pages.find((p) => p.href === '/registrations')).toMatchObject({
			text: 'Waiting to join',
			area: 'Support',
			entry: 'Devices',
			keywords: expect.stringContaining('join requests')
		});
		expect(allNavPages(admin).has('server-management:overview')).toBe(true);
		expect(allNavPages(viewer).has('server-management:overview')).toBe(false);
	});
});

describe('pageHeadingOf', () => {
	test("is the page's own first h1, not the shell's entry title", () => {
		const main = document.createElement('main');
		main.innerHTML = `<div class="shell-entry-head"><h1>Reports and log</h1></div>
			<div class="page"><div class="page-head"><h1>  Log
			forwarding </h1></div></div>`;
		expect(pageHeadingOf(main)).toBe('Log forwarding');
		main.innerHTML = '<div class="shell-entry-head"><h1>Server</h1></div>';
		expect(pageHeadingOf(main)).toBe('');
		expect(pageHeadingOf(null)).toBe('');
	});
});
