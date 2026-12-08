/**
 * The rail, area entry list, under-title tab row, phone bottom bar and
 * document title, worked out from the navigation the server sent
 * (bootstrap `nav`, from console/access/nav.go). Pure functions so every
 * rule can be tested without a DOM.
 *
 * The shell never adds or hides entries or tabs: what the server sent is
 * what the person may open.
 */

import type { NavArea, NavTab } from '#lib/api/console.ts';
import { redirectTarget } from '#lib/redirects.ts';

/**
 * Resolve a console path and query string into the server nav's tab page key.
 * Old addresses that redirect (lib/redirects.ts) resolve through their target
 * so bookmarks and links highlight the right area, entry and tab immediately.
 */
export function pageKey(
	path: string,
	search: { get(name: string): string | null; toString(): string } | string = ''
): string {
	const rawSearch = typeof search === 'string' ? search : search.toString();
	const redirected = redirectTarget(path, rawSearch);
	let effectivePath = path;
	let q: { get(name: string): string | null };
	if (redirected) {
		const [addr = ''] = redirected.split('#');
		const [rPath = '', rQuery = ''] = addr.split('?');
		effectivePath = rPath;
		q = new URLSearchParams(rQuery);
	} else {
		q = typeof search === 'string' ? new URLSearchParams(search) : search;
	}

	const [first = '', second = ''] = effectivePath.replace(/^\/+/, '').split('/');
	const tab = (q.get('tab') ?? '').toLowerCase();

	if (first === '') return 'dashboard';
	if (first === 'devices' && second === 'add') {
		if (!tab) return 'devices-add';
		if (tab === 'agents') return 'devices-add:companion';
		if (tab === 'receiver') return 'devices-add:silent-install';
		return `devices-add:${tab}`;
	}
	if (first === 'help-requests' && second === 'feedback') return 'quick-support-feedback';
	if (first === 'settings') {
		if (second === 'wazuh') return 'settings:wazuh';
		return `settings:${tab || 'general'}`;
	}
	if (first === 'server-management') return 'server-management:overview';
	if (first === 'server' && second) return `server-${second}`;
	if (first === 'security-audit') {
		if (tab === 'events' || tab === 'forwarding') return `security-audit:${tab}`;
		return 'security-audit:audit';
	}
	if (first === 'billing') {
		if (tab === 'sessions' || tab === 'reports') return `billing:${tab}`;
		return 'billing:packages';
	}
	return first;
}

/**
 * Detail and sub-pages keep their own <h1> and do not show the entry title
 * and tab strip above them, while still highlighting their parent entry in
 * the rail and entry list.
 */
export function isDetailPath(path: string): boolean {
	const parts = path.replace(/^\/+/, '').split('/').filter(Boolean);
	if (parts.length < 2) return false;
	const [first, second, third] = parts;
	if (first === 'users' || first === 'organizations' || first === 'authorize-device' || first === 'policies')
		return true;
	if (first === 'cdap' && second === 'devices' && third) return true;
	if (first === 'remote' && second === 'session') return true;
	if (first === 'settings' && second === 'wazuh' && third === 'alerts') return true;
	return false;
}

export interface NavModelTab {
	tab: NavTab;
	active: boolean;
}

export interface NavModelEntry {
	id: string;
	text: string;
	href: string;
	countId: string | null;
	tabs: NavModelTab[];
	active: boolean;
}

export interface NavModelArea {
	id: string;
	icon: string;
	text: string;
	/** First visible entry's address: clicking the area on the rail lands here */
	href: string;
	entries: NavModelEntry[];
	active: boolean;
}

export interface NavModel {
	areas: NavModelArea[];
	/** Area holding the current page, or null when the page is outside the menu */
	activeArea: NavModelArea | null;
	/** Area shown in the secondary column: activeArea, else the first visible area */
	shownArea: NavModelArea | null;
	activeEntry: NavModelEntry | null;
	activeTab: NavTab | null;
	/** True when the account has more than one area (hides rail buttons & phone bottom bar when false) */
	showAreaRail: boolean;
	/** True when the shell draws the entry <h1> and tab row above the page */
	showEntryHead: boolean;
	/** True when the shell draws the under-title tab strip */
	showEntryTabs: boolean;
	/** True when the current page is a detail/sub-page */
	isDetail: boolean;
	/** True when Settings is shown in the secondary column */
	isSettings: boolean;
}

/**
 * Build the view model for the rail, entry list and entry tabs from the
 * server's navigation and the current page key.
 */
export function buildNavModel(nav: readonly NavArea[], key: string, isDetail = false): NavModel {
	// Install opens its first tab for a tab the account doesn't have, as the
	// page does (pickAddTab)
	if (key.startsWith('devices-add:') && !allNavPages(nav).has(key)) key = 'devices-add';
	let activeArea: NavModelArea | null = null;
	let activeEntry: NavModelEntry | null = null;
	let activeTab: NavTab | null = null;

	const areas: NavModelArea[] = [];
	for (const a of nav) {
		const entries: NavModelEntry[] = [];
		for (const e of a.entries) {
			if (!e.tabs.length) continue;
			let entryActive = false;
			let matchedInstallFallback = false;
			const tabs: NavModelTab[] = e.tabs.map((tab) => {
				let active = tab.page === key;
				if (
					!active &&
					key === 'devices-add' &&
					!matchedInstallFallback &&
					tab.page.startsWith('devices-add:')
				) {
					active = true;
					matchedInstallFallback = true;
				}
				if (active) entryActive = true;
				return { tab, active };
			});
			const entryModel: NavModelEntry = {
				id: e.id,
				text: e.text,
				href: e.href || (e.tabs[0]?.href ?? ''),
				countId: e.countId,
				tabs,
				active: entryActive
			};
			if (entryActive) {
				activeEntry = entryModel;
				activeTab = tabs.find((t) => t.active)?.tab ?? null;
			}
			entries.push(entryModel);
		}
		if (!entries.length) continue;
		const areaActive = entries.some((e) => e.active);
		const areaModel: NavModelArea = {
			id: a.id,
			icon: a.icon,
			text: a.text,
			href: entries[0]?.href ?? '',
			entries,
			active: areaActive
		};
		if (areaActive) activeArea = areaModel;
		areas.push(areaModel);
	}

	const shownArea = activeArea ?? areas[0] ?? null;
	const multiOrNamed =
		activeEntry !== null &&
		activeTab !== null &&
		(activeEntry.tabs.length > 1 || activeEntry.text !== activeTab.text);
	const showEntryHead = !isDetail && multiOrNamed;
	const showEntryTabs = showEntryHead;

	return {
		areas,
		activeArea,
		shownArea,
		activeEntry,
		activeTab,
		showAreaRail: areas.length > 1,
		showEntryHead,
		showEntryTabs,
		isDetail,
		isSettings: shownArea?.id === 'settings'
	};
}

/**
 * The page's own title: its first h1 that is not the shell's entry title.
 * The shell names a page with it when the menu has no entry for the page
 * (the account may open it, but it is not in the account's menu) or the
 * page is a detail page that sets no title of its own.
 */
export function pageHeadingOf(main: ParentNode | null): string {
	if (!main) return '';
	for (const h of main.querySelectorAll('h1')) {
		if (h.closest('.shell-entry-head')) continue;
		const text = h.textContent?.replace(/\s+/g, ' ').trim();
		if (text) return text;
	}
	return '';
}

/**
 * Browser tab title: names tab and entry ("All devices - Devices - NeoDesk"),
 * deduplicating when they match ("Home - NeoDesk"), or falls back to the
 * page's own title when outside the menu or on a detail page.
 */
export function documentTitle(
	model: Pick<NavModel, 'activeEntry' | 'activeTab' | 'isDetail'>,
	pageTitle: string | null | undefined,
	appName: string
): string {
	if (!model.isDetail && model.activeEntry && model.activeTab) {
		const tab = model.activeTab.text;
		const entry = model.activeEntry.text;
		if (tab && entry && tab !== entry) return `${tab} - ${entry} - ${appName}`;
		const one = tab || entry;
		return one ? `${one} - ${appName}` : appName;
	}
	if (pageTitle) return `${pageTitle} - ${appName}`;
	return appName;
}

/**
 * Pages whose own internal tabs stay as a quieter second row beneath the
 * shell's entry tab row (until later page steps fold them).
 */
export const PAGES_WITH_SECOND_TAB_ROW: ReadonlySet<string> = new Set([
	'automation',
	'dataguard',
	'fleet',
	'toolkit',
	'security-checks',
	'server-management:overview',
	'settings:wazuh'
]);

/** Whether the current page has a second row of tabs inside the page body */
export function hasSecondTabRow(model: Pick<NavModel, 'showEntryTabs' | 'activeTab'>): boolean {
	return model.showEntryTabs && !!model.activeTab && PAGES_WITH_SECOND_TAB_ROW.has(model.activeTab.page);
}

/** Every visible tab key across the whole navigation (for cross-links in widgets) */
export function allNavPages(nav: readonly NavArea[]): Set<string> {
	return new Set(nav.flatMap((a) => a.entries.flatMap((e) => e.tabs.map((t) => t.page))));
}

/** Every visible tab with its area and entry, for global search (Ctrl+K) */
export interface SearchPage {
	text: string;
	href: string;
	area: string;
	entry: string;
	keywords: string;
	external: boolean;
}

export function searchPages(nav: readonly NavArea[]): SearchPage[] {
	return nav.flatMap((a) =>
		a.entries.flatMap((e) =>
			e.tabs.map((t) => ({
				text: t.text,
				href: t.href,
				area: a.text,
				entry: e.text,
				keywords: t.keywords,
				external: t.external
			}))
		)
	);
}

/**
 * The menu's place of each address: area, entry and tab texts, for search
 * results outside the page list (settings found in the settings index)
 */
export function menuPlaces(nav: readonly NavArea[]): (href: string) => readonly string[] | null {
	const places = new Map<string, readonly string[]>();
	for (const a of nav)
		for (const e of a.entries)
			for (const t of e.tabs) if (!places.has(t.href)) places.set(t.href, [a.text, e.text, t.text]);
	return (href) => places.get(href.split('#')[0] ?? '') ?? null;
}

/** sessionStorage key for the entry list scroll position */
export const SCROLL_KEY = 'nd_ux35_sidebar_scroll';
