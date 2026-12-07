<!--
  The secondary column beside the rail (204 px on desktop): one flat list
  of the active area's entries (or the nine Settings sections when Settings
  is active), with no groups, chevrons, "Show more" or resize handle, plus
  the footer attribution at the bottom.

  Below 1100 px (and on remote session pages) it becomes a slide-in drawer
  with the area switcher at the top. At phone width (767 px and below) it
  opens as a bottom sheet listing the active area's entries, Your account
  and Help.
-->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { chat } from '#lib/chat/client.svelte.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { session } from '#lib/state/session.svelte.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import IconButton from '#lib/ui/IconButton.svelte';
	import type { BrandingExtras } from './api.ts';
	import BrandLogo from './BrandLogo.svelte';
	import { live } from './live-events.svelte.ts';
	import { SCROLL_KEY, type NavModel, type NavModelEntry } from './nav-model.ts';

	interface Props {
		id: string;
		model: NavModel;
		/** Drawer mode (below 1100 px, immersive or remote session page) */
		drawer: boolean;
		/** Phone width (767 px and below): opens as a bottom sheet */
		phone?: boolean;
		/** The drawer or bottom sheet is open */
		open?: boolean;
		/** A link or close button was clicked (closes the drawer/sheet) */
		onlinkclick?: () => void;
		/** Help inside the drawer/sheet: opens the Help panel */
		onhelp?: () => void;
		branding: BrandingExtras | null;
		element?: HTMLElement | null;
	}

	let {
		id,
		model,
		drawer,
		phone = false,
		open = false,
		onlinkclick,
		onhelp,
		branding,
		element = $bindable(null)
	}: Props = $props();

	let nav = $state<HTMLElement | null>(null);

	onMount(() => {
		const save = () => {
			try {
				sessionStorage.setItem(SCROLL_KEY, String(nav?.scrollTop ?? 0));
			} catch {
				/* ignore */
			}
		};
		void tick().then(() => {
			if (!nav) return;
			let top = 0;
			try {
				top = parseInt(sessionStorage.getItem(SCROLL_KEY) ?? '', 10);
			} catch {
				/* ignore */
			}
			if (top > 0) nav.scrollTop = top;
			const a = nav.querySelector<HTMLElement>('[aria-current="page"]');
			if (
				a &&
				(a.offsetTop < nav.scrollTop || a.offsetTop + a.offsetHeight > nav.scrollTop + nav.clientHeight)
			)
				nav.scrollTop = Math.max(0, a.offsetTop - nav.clientHeight / 2);
		});
		window.addEventListener('pagehide', save);
		return () => window.removeEventListener('pagehide', save);
	});

	/* ── Brand name & footer ── */

	const appName = $derived(session.appName);
	const logoType = $derived(branding?.logoType || session.raw?.branding.logoType || 'default');
	const showPoweredBy = $derived(branding ? branding.showPoweredBy : true);
	const PROJECT_URL = 'https://github.com/neodeskapp/neodesk';
	const footerText = $derived(branding?.footerText ?? '');
	const poweredBy = $derived(`${t('branding.powered_by')} NeoDesk`);
	const entries = $derived(model.shownArea?.entries ?? []);
	const isPhoneSheet = $derived(drawer && phone);
	const navLabel = $derived(
		model.isSettings ? tf('nav.settings_sections', 'Settings sections') : t('nav.main')
	);
</script>

{#snippet entryRow(e: NavModelEntry)}
	<li>
		<a
			href={link(e.href)}
			class={['nav-entry', e.active && 'active']}
			aria-current={e.active ? 'page' : undefined}
			onclick={() => onlinkclick?.()}
		>
			<span class="nav-label">{e.text}</span>
			{#if e.countId === 'reg-sidebar-badge' && live.registrations}
				<span class="nav-count warn">
					<span class="sr-only"
						>{tf('nav.registrations_waiting', '{count} waiting', {
							count: formatNumber(live.registrations)
						})}</span
					>
					<span aria-hidden="true">{live.registrations}</span>
				</span>
			{:else if e.countId === 'chat-unread' && chat.total}
				<span class="nav-count warn">
					<span class="sr-only">{t('chat.unread_count', { count: formatNumber(chat.total) })}</span>
					<span aria-hidden="true">{chat.total > 99 ? '99+' : chat.total}</span>
				</span>
			{/if}
		</a>
	</li>
{/snippet}

<div
	bind:this={element}
	{id}
	class={['shell-sidebar', drawer && 'is-drawer', isPhoneSheet && 'is-sheet', drawer && open && 'is-open']}
	role={drawer && open ? 'dialog' : undefined}
	aria-modal={drawer && open ? 'true' : undefined}
	aria-label={drawer && open ? model.shownArea?.text || t('nav.main') : undefined}
	inert={drawer && !open}
>
	<div class="area-nav-head">
		{#if isPhoneSheet}
			<span class="site-name">{model.shownArea?.text || appName}</span>
			<IconButton icon="close" label={t('common.close')} onclick={() => onlinkclick?.()} />
		{:else if model.isSettings}
			<span class="site-name">{model.shownArea?.text}</span>
			{#if drawer}
				<IconButton icon="close" label={t('common.close')} onclick={() => onlinkclick?.()} />
			{/if}
		{:else}
			<a class="site-brand" href={link('/')} onclick={() => onlinkclick?.()}>
				{#if logoType === 'text' && branding?.logoText}
					<span class={['logo-text', branding.logoTextAccent && 'has-second-line']}>
						<span>{branding.logoText}</span>{#if branding.logoTextAccent}<span class="logo-text-accent"
								>{branding.logoTextAccent}</span
							>{/if}
					</span>
				{:else}
					<span class="site-name">{appName}</span>
				{/if}
			</a>
			{#if drawer}
				<IconButton icon="close" label={t('common.close')} onclick={() => onlinkclick?.()} />
			{/if}
		{/if}
	</div>

	{#if drawer && !isPhoneSheet && model.showAreaRail}
		<div class="drawer-areas" role="navigation" aria-label={tf('nav.areas', 'Areas')}>
			{#each model.areas as area (area.id)}
				<a
					class={['drawer-area', area.active && 'is-active']}
					href={link(area.href)}
					aria-current={area.active ? 'true' : undefined}
					onclick={() => onlinkclick?.()}
				>
					<Icon name={area.icon} />
					<span>{area.text}</span>
				</a>
			{/each}
		</div>
	{/if}

	<nav class="area-list" bind:this={nav} aria-label={navLabel}>
		<ul class="nav-list">
			{#each entries as e (e.id)}
				{@render entryRow(e)}
			{/each}
		</ul>

		{#if isPhoneSheet}
			<div class="sheet-extra">
				<a class="nav-entry" href={link('/account')} onclick={() => onlinkclick?.()}>
					<span class="nav-label">{t('account.title')}</span>
				</a>
				<button
					type="button"
					class="nav-entry nav-entry-btn"
					aria-haspopup="dialog"
					onclick={() => onhelp?.()}
				>
					<span class="nav-label">{t('nav.help')}</span>
				</button>
			</div>
		{/if}
	</nav>

	{#if drawer && !isPhoneSheet}
		<div class="drawer-help">
			<button type="button" class="help-entry" aria-haspopup="dialog" onclick={() => onhelp?.()}>
				<Icon name="menu_book" />
				<span class="nav-label">{t('nav.help')}</span>
			</button>
		</div>
	{/if}

	{#if footerText || showPoweredBy}
		<footer class="area-nav-foot">
			{#if footerText}<span class="footer-custom">{footerText}</span>{/if}
			{#if showPoweredBy}
				<div class="powered-row">
					<a
						class="powered-by"
						href={PROJECT_URL}
						target="_blank"
						rel="noopener noreferrer"
						title={poweredBy}
						aria-label={poweredBy}
					>
						<BrandLogo />
					</a>
					{#if session.appVersion}<span class="powered-version">{session.appVersion}</span>{/if}
				</div>
			{/if}
		</footer>
	{/if}
</div>

<style>
	.shell-sidebar {
		position: sticky;
		top: var(--viewing-banner-h, 0px);
		display: flex;
		flex: none;
		flex-direction: column;
		box-sizing: border-box;
		width: var(--nav-w);
		height: calc(100vh - var(--viewing-banner-h, 0px));
		height: calc(100dvh - var(--viewing-banner-h, 0px));
		border-inline-end: 1px solid var(--rule);
		background: var(--bg);
		color: var(--text);
	}
	.area-nav-head {
		display: flex;
		flex: none;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		box-sizing: border-box;
		height: var(--topbar-h);
		padding: 0 16px;
		border-bottom: 1px solid var(--rule);
	}
	.site-brand {
		display: flex;
		align-items: center;
		min-width: 0;
		color: var(--text);
		text-decoration: none;
	}
	.site-brand:hover {
		color: var(--text);
		text-decoration: none;
	}
	.site-name {
		overflow: hidden;
		color: var(--text);
		font-size: var(--text-base);
		font-weight: 600;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.logo-text {
		font-size: var(--text-base);
		font-weight: 700;
		line-height: 1.15;
	}
	.logo-text.has-second-line {
		display: inline-flex;
		flex-direction: column;
	}
	.logo-text-accent {
		color: var(--accent);
	}
	.has-second-line .logo-text-accent {
		font-size: var(--text-xs);
		font-weight: 600;
	}

	/* Area strip inside the tablet/session slide-in drawer */
	.drawer-areas {
		display: grid;
		grid-auto-flow: column;
		grid-auto-columns: 1fr;
		gap: 4px;
		flex: none;
		padding: 8px;
		border-bottom: 1px solid var(--rule);
		background: var(--rail-bg);
	}
	.drawer-area {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: 2px;
		min-height: 44px;
		padding: 4px 2px;
		border-radius: var(--radius);
		color: var(--text-muted);
		font-size: 11px;
		font-weight: 500;
		text-decoration: none;
	}
	.drawer-area:hover {
		background: var(--hover);
		color: var(--text);
		text-decoration: none;
	}
	.drawer-area[aria-current='true'] {
		background: var(--bg);
		color: var(--text);
		font-weight: 600;
		box-shadow: inset 0 0 0 1px var(--rule);
	}

	.area-list {
		display: flex;
		flex: 1;
		flex-direction: column;
		min-height: 0;
		padding: 12px 8px;
		overflow-y: auto;
		overscroll-behavior: contain;
	}
	.nav-list {
		display: flex;
		flex-direction: column;
		gap: 2px;
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.nav-entry {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		box-sizing: border-box;
		width: 100%;
		min-height: 36px;
		padding: 6px 10px;
		border: 0;
		border-radius: var(--radius);
		background: transparent;
		color: var(--text-muted);
		font: inherit;
		font-size: var(--text-base);
		font-weight: 450;
		text-align: start;
		text-decoration: none;
		cursor: pointer;
		transition:
			background-color var(--motion),
			color var(--motion);
	}
	.nav-entry:hover {
		background: var(--hover);
		color: var(--text);
		text-decoration: none;
	}
	.nav-entry:focus-visible {
		outline-offset: -2px;
	}
	.nav-entry[aria-current='page'] {
		background: var(--bg-subtle);
		color: var(--text);
		font-weight: 600;
	}
	.nav-label {
		min-width: 0;
		line-height: 1.3;
		overflow-wrap: anywhere;
	}
	.nav-count {
		flex: none;
		min-width: 16px;
		color: var(--text-muted);
		font-size: var(--text-xs);
		font-weight: 500;
		font-variant-numeric: tabular-nums;
		text-align: end;
	}
	.nav-count.warn {
		color: var(--warning);
		font-weight: 600;
	}

	.sheet-extra {
		display: flex;
		flex-direction: column;
		gap: 2px;
		margin-top: 10px;
		padding-top: 10px;
		border-top: 1px solid var(--rule);
	}

	.drawer-help {
		flex: none;
		padding: var(--space-1) 8px;
		border-top: 1px solid var(--rule);
	}
	.help-entry {
		display: flex;
		align-items: center;
		gap: 10px;
		box-sizing: border-box;
		width: 100%;
		min-height: 44px;
		padding: var(--space-1) 10px;
		border: 0;
		border-radius: var(--radius);
		background: transparent;
		color: var(--text);
		font: inherit;
		text-align: start;
		cursor: pointer;
	}
	.help-entry:hover {
		background: var(--hover);
	}
	.help-entry > :global(.material-icons) {
		color: var(--text-muted);
		font-size: 20px;
	}

	.area-nav-foot {
		display: flex;
		flex: none;
		flex-direction: column;
		gap: 4px;
		padding: 10px 16px;
		padding-bottom: calc(10px + env(safe-area-inset-bottom, 0px));
		border-top: 1px solid var(--rule);
		color: var(--text-muted);
		font-size: var(--text-xs);
	}
	.footer-custom {
		overflow-wrap: anywhere;
	}
	.powered-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
		min-height: 22px;
	}
	.powered-by {
		display: flex;
		align-items: center;
		color: var(--text);
		text-decoration: none;
	}
	.powered-by :global(.brand-logo-full) {
		width: auto;
		height: 15px;
	}
	.powered-version {
		flex: none;
		font-variant-numeric: tabular-nums;
	}
	.powered-by:hover {
		opacity: 0.8;
	}
	.powered-by:focus-visible {
		outline: var(--focus-ring);
		outline-offset: 2px;
		border-radius: 2px;
	}

	/* Tablet / session slide-in drawer */
	.shell-sidebar.is-drawer:not(.is-sheet) {
		position: fixed;
		inset-block: 0;
		inset-inline-start: 0;
		z-index: 60;
		width: min(280px, 86vw);
		height: auto;
		background: var(--bg-float);
		transform: translateX(-100%);
		visibility: hidden;
		transition:
			transform var(--motion),
			visibility 0s linear var(--motion);
	}
	.shell-sidebar.is-drawer:not(.is-sheet):dir(rtl) {
		transform: translateX(100%);
	}
	.shell-sidebar.is-drawer:not(.is-sheet).is-open {
		transform: none;
		visibility: visible;
		box-shadow: var(--shadow-float);
		transition: transform var(--motion);
	}

	/* Phone bottom sheet */
	.shell-sidebar.is-sheet {
		position: fixed;
		inset-inline: 0;
		bottom: 0;
		top: auto;
		z-index: 60;
		width: 100%;
		height: auto;
		max-height: 78vh;
		max-height: 78dvh;
		border-inline-end: 0;
		border-top: 1px solid var(--border);
		border-radius: var(--radius) var(--radius) 0 0;
		background: var(--bg-float);
		transform: translateY(100%);
		visibility: hidden;
		transition:
			transform var(--motion),
			visibility 0s linear var(--motion);
	}
	.shell-sidebar.is-sheet.is-open {
		transform: none;
		visibility: visible;
		box-shadow: var(--shadow-float);
		transition: transform var(--motion);
	}
	.shell-sidebar.is-sheet .nav-entry {
		min-height: 44px;
		padding: 8px 12px;
	}
	.shell-sidebar.is-sheet .area-nav-head {
		height: auto;
		padding: 16px 12px 16px 20px;
	}
	.shell-sidebar.is-sheet .area-nav-head .site-name {
		font-size: var(--text-lg);
	}
	.shell-sidebar.is-sheet .area-list {
		padding-inline: 12px;
	}

	@media (pointer: coarse) {
		.nav-entry {
			min-height: 44px;
		}
	}
	@media (forced-colors: active) {
		.nav-entry[aria-current='page'] {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}
</style>
