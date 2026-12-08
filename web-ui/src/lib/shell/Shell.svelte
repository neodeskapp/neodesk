<!--
  The console around every page: skip link, emergency/impersonation/demo
  banners, slim left rail (Support, Manage, Settings; Help and Account at
  bottom), secondary entry list (flat list or 9 Settings sections; drawer
  below 1100 px; bottom sheet on phones), top bar (Search, Notifications,
  Quick support), entry title + horizontal tab row above page content, Help
  panel, phone bottom area rail (hidden for single-area accounts), and once
  each: search dialog, idle warning, dialog, toast, device panel and chat
  hosts. Inside a Desktop Mode window (?embed=1) only the page.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount, tick } from 'svelte';
	import { afterNavigate, beforeNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { onImpersonationChange } from '#lib/api/impersonation.ts';
	import ChatHost from '#lib/chat/ChatHost.svelte';
	import { chat } from '#lib/chat/client.svelte.ts';
	import DemoBanner from '#lib/demo/DemoBanner.svelte';
	import DevicePanelHost from '#lib/devices/DevicePanelHost.svelte';
	import GuideReturn from '#lib/guide/GuideReturn.svelte';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import { appPath, link } from '#lib/nav.ts';
	import { consoleSessions } from '#lib/remote/console-sessions.svelte.ts';
	import { fromRemoteScreen } from '#lib/remote/screen-focus.ts';
	import ConsoleViewer from '#lib/remote/viewer/ConsoleViewer.svelte';
	import SessionStrip from '#lib/remote/viewer/SessionStrip.svelte';
	import { liveUpdates } from '#lib/state/live-updates.svelte.ts';
	import { can, session } from '#lib/state/session.svelte.ts';
	import DialogHost from '#lib/ui/DialogHost.svelte';
	import LiveStatus from '#lib/ui/LiveStatus.svelte';
	import SkipLink from '#lib/ui/SkipLink.svelte';
	import ToastHost from '#lib/ui/ToastHost.svelte';
	import { closeDialogs } from '#lib/ui/dialogs.svelte.ts';
	import { focusables, trapTab } from '#lib/ui/focus.ts';
	import { openLayer, openLayers } from '#lib/ui/layers.ts';
	import { closePopups } from '#lib/ui/popups.svelte.ts';
	import { toast } from '#lib/ui/toasts.svelte.ts';
	import { lazy } from '#lib/util/lazy.ts';
	import BottomNav from './BottomNav.svelte';
	import HelpPanel from './HelpPanel.svelte';
	import IdleWarning from './IdleWarning.svelte';
	import Rail from './Rail.svelte';
	import SearchDialog from './SearchDialog.svelte';
	import Sidebar from './Sidebar.svelte';
	import Topbar from './Topbar.svelte';
	import ViewingAsBanner from './ViewingAsBanner.svelte';
	import { brandingExtras } from './api.ts';
	import { live, onPanelEvents, startLiveEvents, stopLiveEvents } from './live-events.svelte.ts';
	import { buildNavModel, documentTitle, isDetailPath, pageHeadingOf, pageKey } from './nav-model.ts';
	import { onPanelEvent, startNotifications, stopNotifications } from './notifications.svelte.ts';
	import { embedded, pageInfo } from './page.svelte.ts';
	import { isSearchShortcut } from './search.ts';
	import { startGuard, stopGuard } from './session-guard.svelte.ts';
	import { viewedName, viewingTitle } from './viewing-as.ts';

	let { children, denied = false }: { children: Snippet; denied?: boolean } = $props();

	const uid = $props.id();
	const sidebarId = `${uid}-sidebar`;
	const helpId = `${uid}-help`;
	const DRAWER_QUERY = '(max-width: 1099px)';
	const PHONE_QUERY = '(max-width: 767px)';
	const restartPrompt = lazy(() => import('#lib/settings/RestartPrompt.svelte'));

	const cs = consoleSessions;
	let narrow = $state(typeof window !== 'undefined' && window.matchMedia(DRAWER_QUERY).matches);
	let phone = $state(typeof window !== 'undefined' && window.matchMedia(PHONE_QUERY).matches);

	const SESSION_ROUTE = '/(console)/remote/session/[deviceId]';
	const routeId = $derived<string | null>(page.route.id);
	const sessionPage = $derived(routeId === SESSION_ROUTE);
	const drawer = $derived(narrow || cs.immersive || sessionPage);
	let drawerOpen = $state(false);
	let helpOpen = $state(false);
	let searchOpen = $state(false);
	const branding = $derived(session.raw ? brandingExtras(session.raw.branding) : null);
	let sidebar = $state<HTMLElement | null>(null);
	let main = $state<HTMLElement | null>(null);
	let railHelpButton = $state<HTMLButtonElement | null>(null);
	let topbarHelpButton = $state<HTMLButtonElement | null>(null);
	const helpOpener = $derived(drawer ? topbarHelpButton : railHelpButton);

	const cleanPath = $derived(appPath(page.url.pathname));
	const detail = $derived(isDetailPath(cleanPath));
	const key = $derived(pageKey(cleanPath, page.url.searchParams));
	const model = $derived(buildNavModel(session.nav, key, detail));
	const showEntryHead = $derived(model.showEntryHead && !denied && !sessionPage && !page.error);
	const showBottomNav = $derived(!sessionPage && model.showAreaRail);
	// Without the bottom bar (one area, a session page, a Desktop Mode window)
	// it takes no room: --bottom-nav-h is 0 for Chat, the save bars and the
	// scroll padding (tokens.css)
	$effect(() => {
		const off = embedded || !showBottomNav;
		document.documentElement.toggleAttribute('data-no-bottom-nav', off);
		return () => document.documentElement.removeAttribute('data-no-bottom-nav');
	});
	// The page's own h1, kept current while the page changes it (a tab, a name)
	let pageHeading = $state('');
	$effect(() => {
		const el = main;
		if (!el) return;
		let frame = 0;
		const read = () => {
			frame = 0;
			pageHeading = pageHeadingOf(el);
		};
		read();
		const watch = new MutationObserver(() => {
			if (!frame) frame = requestAnimationFrame(read);
		});
		watch.observe(el, { subtree: true, childList: true, characterData: true });
		return () => {
			watch.disconnect();
			if (frame) cancelAnimationFrame(frame);
		};
	});
	/** A page outside the menu, or a detail page, keeps its own title */
	const ownTitle = $derived(pageInfo.title || pageHeading || null);
	const currentEntryLabel = $derived(model.activeEntry?.text || ownTitle || session.appName);

	const baseTitle = $derived(documentTitle(model, ownTitle, session.appName));
	const docTitle = $derived(
		session.impersonation
			? viewingTitle(t('impersonation.tab_title', { username: viewedName(session.user) }), baseTitle)
			: baseTitle
	);

	/* ── The open tab in view: a narrow row scrolls to it ── */

	let entryTabs = $state<HTMLElement | null>(null);
	$effect(() => {
		const strip = entryTabs;
		void model.activeTab;
		if (!strip) return;
		void tick().then(() => {
			const tab = strip.querySelector<HTMLElement>('[aria-current="page"]');
			if (!tab) return;
			const box = strip.getBoundingClientRect();
			const own = tab.getBoundingClientRect();
			// Whole pixels: browsers drop a fraction of scrollLeft, which left
			// the tab a quarter of a pixel past the edge in Firefox
			if (own.left < box.left) strip.scrollLeft -= Math.ceil(box.left - own.left);
			else if (own.right > box.right) strip.scrollLeft += Math.ceil(own.right - box.right);
		});
	});

	/* ── Drawer / Phone sheet ── */

	function openDrawer() {
		if (drawer) drawerOpen = true;
	}

	function closeDrawer() {
		drawerOpen = false;
	}

	$effect(() => {
		const el = sidebar;
		if (!drawer || !drawerOpen || !el) return;
		const closed = openLayer({
			kind: 'sheet',
			element: el,
			dismiss: closeDrawer,
			replace: closeDrawer,
			blocking: () => false
		});
		const onKey = (e: KeyboardEvent) => trapTab(el, e);
		el.addEventListener('keydown', onKey);
		const frame = requestAnimationFrame(() => focusables(el)[0]?.focus({ preventScroll: true }));
		document.body.style.overflow = 'hidden';
		return () => {
			cancelAnimationFrame(frame);
			el.removeEventListener('keydown', onKey);
			document.body.style.overflow = '';
			closed();
		};
	});

	$effect(() => {
		if (!drawer) drawerOpen = false;
	});

	/* ── Navigation ── */

	beforeNavigate(({ from, to }) => {
		if (to && from && to.url.pathname !== from.url.pathname) pageInfo.title = null;
	});

	afterNavigate(({ from, to, type }) => {
		closeDialogs();
		closePopups();
		drawerOpen = false;
		if (type === 'enter' || !from || !to || from.url.pathname === to.url.pathname) return;
		if ((to.route.id as string | null) === SESSION_ROUTE) return;
		void tick().then(() => {
			if (openLayers() > 0) return;
			const heading = main?.querySelector<HTMLElement>('h1');
			const target = heading ?? main;
			if (!target) return;
			if (target === heading && !heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
			target.focus({ preventScroll: true });
		});
	});

	/* ── Start: real-time data, session watch ── */

	onMount(() => {
		const mqDrawer = window.matchMedia(DRAWER_QUERY);
		const mqPhone = window.matchMedia(PHONE_QUERY);
		const onDrawerMq = () => {
			narrow = mqDrawer.matches;
		};
		const onPhoneMq = () => {
			phone = mqPhone.matches;
		};
		mqDrawer.addEventListener('change', onDrawerMq);
		mqPhone.addEventListener('change', onPhoneMq);

		startGuard(session.raw?.sessionPolicy);
		const cleanups: (() => void)[] = [
			() => mqDrawer.removeEventListener('change', onDrawerMq),
			() => mqPhone.removeEventListener('change', onPhoneMq),
			stopGuard
		];
		cleanups.push(onImpersonationChange(() => location.reload()));
		if (!embedded) {
			startNotifications();
			cleanups.push(stopNotifications);
			if (can('enrollment.approve')) {
				startLiveEvents();
				cleanups.push(stopLiveEvents, onPanelEvents(onPanelEvent), onPanelEvents(announce));
			}
		}
		return () => cleanups.forEach((fn) => fn());
	});

	function announce(payload: Record<string, unknown>) {
		const str = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');
		if (payload.type === 'help_request') {
			const status = str(payload.status);
			if (status && status !== 'pending' && status !== 'open') return;
			const name = str(payload.hostname) || str(payload.device_name) || str(payload.device_id);
			toast.info(name || t('notifications.help_request'), name ? t('notifications.help_request') : undefined);
		} else if (payload.type === 'registration_pending') {
			const r = (payload.registration ?? {}) as Record<string, unknown>;
			const name = str(r.hostname) || str(r.device_id) || str(r.id);
			toast.info(
				name || t('notifications.kind_registration'),
				name ? t('notifications.kind_registration') : undefined
			);
		}
	}

	/* ── Keys and gestures ── */

	function onkeydown(e: KeyboardEvent) {
		if (embedded || fromRemoteScreen(e) || !isSearchShortcut(e)) return;
		e.preventDefault();
		searchOpen = true;
	}

	let touchX = 0;
	let touchFromEdge = false;
	function ontouchstart(e: TouchEvent) {
		const x = e.touches[0]?.clientX ?? 0;
		touchX = x;
		const rtl = document.documentElement.dir === 'rtl';
		touchFromEdge = rtl ? window.innerWidth - x < 40 : x < 40;
	}
	function ontouchend(e: TouchEvent) {
		if (!drawer || phone || !window.matchMedia('(pointer: coarse)').matches) return;
		const rtl = document.documentElement.dir === 'rtl';
		const raw = (e.changedTouches[0]?.clientX ?? touchX) - touchX;
		const dx = rtl ? -raw : raw;
		if (dx > 80 && touchFromEdge && !drawerOpen) openDrawer();
		else if (dx < -80 && drawerOpen) closeDrawer();
	}
</script>

<svelte:head
	><title>{chat.total ? `(${chat.total}) ` : ''}{docTitle}</title
	>{#if session.raw?.branding.appDescription}<meta
			name="description"
			content={session.raw.branding.appDescription}
		/>{/if}</svelte:head
>
<svelte:document {onkeydown} {ontouchstart} {ontouchend} />

{#if embedded}
	<main bind:this={main} id="main-content" class="main-content is-embedded" tabindex="-1">
		{@render children()}
	</main>
{:else}
	<SkipLink />
	{#if session.emergencyMode}
		<div class="emergency-banner" role="alert">{t('auth.emergency_mode_banner')}</div>
	{/if}
	{#if session.impersonation}<ViewingAsBanner />{:else if __ND_DEMO__}<DemoBanner />{/if}
	<div class={['shell', sessionPage && 'is-session', !showBottomNav && 'no-bottom-nav']}>
		{#if !drawer}
			<Rail
				{model}
				{branding}
				{helpOpen}
				{helpId}
				bind:helpButton={railHelpButton}
				onhelp={() => (helpOpen = !helpOpen)}
			/>
		{/if}
		<Sidebar
			bind:element={sidebar}
			id={sidebarId}
			{model}
			{drawer}
			{phone}
			open={drawerOpen}
			onlinkclick={closeDrawer}
			onhelp={() => {
				closeDrawer();
				helpOpen = true;
			}}
			{branding}
		/>
		{#if drawer && drawerOpen}
			<div class="drawer-overlay" aria-hidden="true" onclick={closeDrawer}></div>
		{/if}
		<div class="shell-main" inert={drawer && drawerOpen}>
			{#if !cs.immersive}
				<Topbar
					currentEntry={currentEntryLabel}
					{drawer}
					{phone}
					{drawerOpen}
					{sidebarId}
					{helpOpen}
					{helpId}
					bind:helpButton={topbarHelpButton}
					ondrawer={() => (drawerOpen ? closeDrawer() : openDrawer())}
					onsearch={() => (searchOpen = true)}
					onhelp={() => (helpOpen = !helpOpen)}
				/>
				{#if !sessionPage}<SessionStrip />{/if}
			{/if}
			<div class="shell-body">
				<main
					bind:this={main}
					id="main-content"
					class={['main-content', sessionPage && 'is-session', showEntryHead && 'has-shell-head']}
					tabindex="-1"
				>
					<GuideReturn />
					{#if liveUpdates.paused && liveUpdates.active > 0 && liveUpdates.lines === 0}<LiveStatus
							fallback
						/>{/if}
					{#if showEntryHead && model.activeEntry}
						<div class="shell-entry-head">
							<h1 class="shell-entry-title">{model.activeEntry.text}</h1>
							<nav class="shell-entry-tabs" aria-label={model.activeEntry.text} bind:this={entryTabs}>
								{#each model.activeEntry.tabs as item (item.tab.page)}
									<a
										class="shell-entry-tab"
										href={link(item.tab.href)}
										aria-current={item.active ? 'page' : undefined}
										target={item.tab.external ? '_blank' : undefined}
										rel={item.tab.external ? 'noopener noreferrer' : undefined}
									>
										<span>{item.tab.text}</span>
										{#if item.tab.countId === 'reg-sidebar-badge' && live.registrations}
											<span class="tab-count">
												<span class="sr-only"
													>{tf('nav.registrations_waiting', '{count} waiting', {
														count: formatNumber(live.registrations)
													})}</span
												>
												<span aria-hidden="true">{live.registrations}</span>
											</span>
										{:else if item.tab.countId === 'chat-unread' && chat.total}
											<span class="tab-count">
												<span class="sr-only"
													>{t('chat.unread_count', { count: formatNumber(chat.total) })}</span
												>
												<span aria-hidden="true">{chat.total > 99 ? '99+' : chat.total}</span>
											</span>
										{/if}
									</a>
								{/each}
							</nav>
						</div>
					{/if}
					{#if cs.count}<ConsoleViewer />{/if}
					{@render children()}
				</main>
				<HelpPanel bind:open={helpOpen} docked={!drawer} id={helpId} opener={helpOpener} />
			</div>
		</div>
		{#if showBottomNav}<BottomNav areas={model.areas} />{/if}
	</div>
	<SearchDialog bind:open={searchOpen} />
{/if}
<IdleWarning />
<DialogHost />
{#if can('server.config')}
	{#await restartPrompt.optional() then prompt}<prompt.default />{/await}
{/if}
<ToastHost />
<DevicePanelHost />
<ChatHost />

<style>
	.emergency-banner {
		padding: var(--space-2) var(--space-4);
		background: var(--danger);
		color: var(--on-accent);
		font-weight: 600;
	}
	.shell {
		display: flex;
		min-height: 100vh;
		min-height: 100dvh;
		background: var(--bg);
		color: var(--text);
	}
	.shell.is-session {
		height: calc(100vh - var(--viewing-banner-h, 0px));
		height: calc(100dvh - var(--viewing-banner-h, 0px));
		overflow: hidden;
	}
	.shell.is-session :global(.shell-topbar) {
		top: 0;
	}
	.shell-main {
		display: flex;
		flex: 1;
		flex-direction: column;
		min-width: 0;
	}
	.shell-body {
		display: flex;
		flex: 1;
		min-height: 0;
	}
	.main-content {
		flex: 1;
		min-width: 0;
		padding: var(--page-pad-y, var(--space-5)) var(--page-pad) var(--space-7);
	}
	.main-content:focus {
		outline: none;
	}
	.main-content.is-session {
		display: flex;
		flex-direction: column;
		min-height: 0;
		padding: 0;
		overflow: hidden;
	}
	.main-content :global(h1[tabindex='-1']:focus) {
		outline: none;
	}
	.main-content.is-embedded {
		display: block;
		padding: var(--space-4);
	}

	/* Entry title + horizontal tab row above page content (matches mock-up rail.css) */
	.shell-entry-head {
		margin-bottom: 20px;
	}
	.shell-entry-title {
		margin: 0 0 12px;
		color: var(--text);
		font-size: var(--text-xl);
		font-weight: 600;
		line-height: 1.25;
		letter-spacing: -0.015em;
	}
	.shell-entry-tabs {
		--tab-ring-room: 6px;
		display: flex;
		align-items: center;
		gap: 4px;
		margin-inline: calc(-1 * var(--tab-ring-room));
		padding-inline: var(--tab-ring-room);
		scroll-padding-inline: var(--tab-ring-room);
		background: linear-gradient(var(--rule), var(--rule)) no-repeat bottom / 100% 1px content-box;
		overflow-x: auto;
		scrollbar-width: none;
	}
	.shell-entry-tabs::-webkit-scrollbar {
		display: none;
	}
	.shell-entry-tab {
		position: relative;
		display: inline-flex;
		flex: none;
		align-items: center;
		gap: 6px;
		padding: 8px 12px 10px;
		color: var(--text-muted);
		font-size: var(--text-base);
		font-weight: 500;
		white-space: nowrap;
		text-decoration: none;
		transition: color var(--motion);
	}
	.shell-entry-tab:first-child {
		padding-inline-start: 0;
	}
	.shell-entry-tab:hover {
		color: var(--text);
		text-decoration: none;
	}
	.shell-entry-tab[aria-current='page'] {
		color: var(--text);
		font-weight: 600;
	}
	.shell-entry-tab[aria-current='page']::after {
		content: '';
		position: absolute;
		inset-inline: 12px;
		bottom: 0;
		height: 2px;
		background: var(--text);
	}
	.shell-entry-tab:first-child[aria-current='page']::after {
		inset-inline-start: 0;
	}
	.shell-entry-tab:focus-visible {
		outline: none;
	}
	.shell-entry-tab:focus-visible::before {
		content: '';
		position: absolute;
		inset-block: 3px;
		inset-inline: 2px;
		border: var(--focus-ring);
		border-radius: var(--control-radius);
		pointer-events: none;
	}
	.shell-entry-tab:first-child:focus-visible::before {
		inset-inline-start: calc(-1 * var(--tab-ring-room));
	}
	.tab-count {
		color: var(--warning);
		font-size: var(--text-xs);
		font-weight: 600;
		font-variant-numeric: tabular-nums;
	}

	/* Hide duplicate page <h1> when the shell renders the entry title & tabs,
	   keeping actions, metadata, descriptions and Settings search intact */
	.main-content.has-shell-head :global(.page:not(.no-access) > .page-head > h1) {
		display: none;
	}
	.main-content.has-shell-head :global(.page:not(.no-access) > .page-head:not(:has(> :not(h1)))) {
		display: none;
		margin: 0;
	}
	/* Compact settings page-head grid when its <h1> is hidden */
	@media (min-width: 1200px) {
		.main-content.has-shell-head :global(.settings-page > .page-head > .page-description) {
			grid-row: 1;
		}
		.main-content.has-shell-head :global(.settings-page > .page-head > .settings-search) {
			grid-row: 1;
		}
	}

	/* Second row of tabs inside pages that keep their own sub-tabs: quieter */
	.main-content.has-shell-head :global(.tabs) {
		gap: var(--space-3);
	}
	.main-content.has-shell-head :global(.tabs .tab) {
		min-height: 32px;
		font-size: var(--text-sm);
		font-weight: 500;
	}
	.main-content.has-shell-head :global(.tabs .tab[aria-selected='true']) {
		border-bottom-color: var(--text-muted);
		color: var(--text);
		font-weight: 600;
	}

	.drawer-overlay {
		position: fixed;
		inset: 0;
		z-index: 55;
		background: rgba(0, 0, 0, 0.35);
	}
	@media (max-width: 767px) {
		.main-content {
			padding-bottom: calc(var(--bottom-nav-h) + 20px + env(safe-area-inset-bottom, 0px));
		}
		.shell.no-bottom-nav .main-content,
		.main-content.is-session {
			padding-bottom: calc(20px + env(safe-area-inset-bottom, 0px));
		}
		.shell-entry-tab {
			padding: 8px 8px 10px;
			font-size: var(--text-sm);
		}
		.shell-entry-tab:first-child {
			padding-inline-start: 0;
		}
		.shell-entry-tab[aria-current='page']::after {
			inset-inline: 8px;
		}
		.shell-entry-tab:first-child[aria-current='page']::after {
			inset-inline-start: 0;
		}
	}
	@media (forced-colors: active) {
		.shell-entry-tab[aria-current='page']::after {
			height: 3px;
			background: Highlight;
		}
	}
</style>
