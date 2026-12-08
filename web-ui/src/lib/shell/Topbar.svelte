<!--
  The top bar (52 px):
  - Desktop (>= 1100 px, non-session): Search trigger (Ctrl+K) on the start,
    notifications bell and bordered Quick support button at the end. No
    breadcrumb (the rail, entry list and entry title show where you are),
    no ChatButton (chat unread count sits on the Chat entry), and no
    Help/Account buttons (they sit at the bottom of the left rail).
  - Tablet (768-1099 px) and remote session pages: drawer menu button and
    brand mark, Search, notifications bell, Quick support, Help and Account.
  - Phone (<= 767 px): entry sheet trigger (menu icon, current entry name,
    chevron) on the start; Quick support, notifications, Search and Account
    at the end.
-->
<script lang="ts">
	import { i18n, t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { closeQuickSupport, openQuickSupport, quickSupport } from '#lib/onboard/open.svelte.ts';
	import QuickSupportDialog from '#lib/onboard/QuickSupportDialog.svelte';
	import { can, session } from '#lib/state/session.svelte.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import IconButton from '#lib/ui/IconButton.svelte';
	import { ICONS } from '#lib/util/display.ts';
	import AccountMenu from './AccountMenu.svelte';
	import BrandLogo from './BrandLogo.svelte';
	import NotificationsMenu from './NotificationsMenu.svelte';
	import { shortcutHint } from './search.ts';

	interface Props {
		/** Current entry label for the phone top bar sheet button */
		currentEntry: string;
		drawer: boolean;
		phone: boolean;
		drawerOpen: boolean;
		sidebarId: string;
		helpOpen: boolean;
		helpId: string;
		helpButton?: HTMLButtonElement | null;
		ondrawer: (opener: HTMLElement) => void;
		onsearch: () => void;
		onhelp: () => void;
	}

	let {
		currentEntry,
		drawer,
		phone,
		drawerOpen,
		sidebarId,
		helpOpen,
		helpId,
		helpButton = $bindable(null),
		ondrawer,
		onsearch,
		onhelp
	}: Props = $props();

	const isMac =
		typeof navigator !== 'undefined' && /Mac|iP(hone|ad|od)/.test(navigator.platform || navigator.userAgent);
	const kbdParts = $derived(shortcutHint(i18n.lang, isMac).split(' '));
</script>

<header class={['shell-topbar', phone && 'is-phone']}>
	{#if phone}
		<button
			type="button"
			class="phone-nav-btn"
			aria-controls={sidebarId}
			aria-expanded={drawerOpen}
			onclick={(e) => ondrawer(e.currentTarget)}
		>
			<Icon name="menu" />
			<span class="phone-nav-label">{currentEntry || session.appName}</span>
			<Icon name="expand_more" class="phone-nav-chevron" />
		</button>

		<div class="topbar-actions phone-actions">
			{#if can('device.connect')}
				<IconButton
					icon={ICONS.help_request}
					label={t('onboard.support.button')}
					aria-haspopup="dialog"
					onclick={() => openQuickSupport()}
				/>
			{/if}
			<NotificationsMenu />
			<IconButton icon="search" label={t('search.title')} aria-haspopup="dialog" onclick={onsearch} />
			<AccountMenu />
		</div>
	{:else}
		<div class="topbar-left">
			{#if drawer}
				<span class="menu-btn">
					<IconButton
						icon="menu"
						label={t('ux35.open_menu')}
						aria-controls={sidebarId}
						aria-expanded={drawerOpen}
						onclick={(e) => ondrawer(e.currentTarget)}
					/>
				</span>
				<a class="topbar-logo" href={link('/')} title={session.appName}>
					<BrandLogo mark name={session.appName} /><span class="sr-only">{session.appName}</span>
				</a>
			{/if}

			<button
				type="button"
				class="search-trigger"
				aria-haspopup="dialog"
				aria-keyshortcuts="Control+K Meta+K /"
				onclick={onsearch}
			>
				<span class="search-field">
					<Icon name="search" />
					<span class="search-label">{t('search.placeholder')}</span>
					<span class="search-keys" aria-hidden="true">
						{#each kbdParts as key (key)}<kbd class="search-kbd">{key}</kbd>{/each}
					</span>
				</span>
			</button>
		</div>

		<div class="topbar-actions">
			<NotificationsMenu />
			{#if can('device.connect')}
				<button
					type="button"
					class="quick-support-btn"
					aria-haspopup="dialog"
					title={t('onboard.support.button')}
					onclick={() => openQuickSupport()}
				>
					<Icon name={ICONS.help_request} />
					<span class="quick-support-label">{t('onboard.support.button')}</span>
				</button>
			{/if}
			{#if drawer}
				<span class="help-btn">
					<IconButton
						bind:element={helpButton}
						icon="menu_book"
						label={t('nav.help')}
						aria-haspopup="dialog"
						aria-expanded={helpOpen}
						aria-controls={helpOpen ? helpId : undefined}
						onclick={onhelp}
					/>
				</span>
				<AccountMenu />
			{/if}
		</div>
	{/if}
</header>

{#if quickSupport.open}
	{#key quickSupport.session}
		<QuickSupportDialog session={quickSupport.session} onclose={closeQuickSupport} />
	{/key}
{/if}

<style>
	.shell-topbar {
		--icon-btn-size: var(--control-h);
		position: sticky;
		top: var(--viewing-banner-h, 0px);
		z-index: var(--layer-topbar);
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-4);
		box-sizing: border-box;
		height: var(--topbar-h);
		padding-block: 0;
		padding-inline: var(--page-pad);
		border-bottom: 1px solid var(--rule);
		background: var(--bg);
	}
	.topbar-left {
		display: flex;
		flex: 1 1 auto;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
	}
	.topbar-logo {
		display: inline-flex;
		flex: none;
		align-items: center;
		min-height: var(--control-h);
		padding-inline: var(--space-1);
		color: var(--text);
	}

	/* Search trigger: matches mock-up 380 px bordered field with Ctrl K */
	.search-trigger {
		display: inline-flex;
		flex: 0 1 380px;
		align-items: center;
		min-width: var(--control-h);
		max-width: 100%;
		padding: 0;
		border: 0;
		border-radius: var(--radius);
		background: transparent;
		color: var(--text-muted);
		font: inherit;
		font-size: var(--text-sm);
		text-align: start;
		cursor: pointer;
		container: search-trigger / inline-size;
	}
	.search-field {
		display: flex;
		flex: 1;
		align-items: center;
		gap: 8px;
		box-sizing: border-box;
		min-width: 0;
		height: var(--control-h);
		padding-block: 0;
		padding-inline: 10px 8px;
		border: 1px solid var(--border);
		border-radius: var(--radius);
		background: var(--bg);
		transition:
			border-color var(--motion),
			background-color var(--motion);
	}
	.search-trigger:hover .search-field {
		background: var(--bg-subtle);
	}
	.search-field > :global(.material-icons) {
		font-size: 20px;
	}
	.search-label {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.search-keys {
		display: inline-flex;
		flex: none;
		gap: 3px;
	}
	.search-kbd {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: 20px;
		height: 20px;
		padding: 0 5px;
		border: 1px solid var(--rule);
		border-radius: var(--radius-sm);
		background: var(--bg-subtle);
		color: var(--text-muted);
		font-family: var(--font);
		font-size: 11px;
		font-weight: 500;
		line-height: 1;
	}
	@container search-trigger (max-width: 130px) {
		.search-field {
			justify-content: center;
			padding: 0;
			border-color: transparent;
			background: transparent;
		}
		.search-trigger:hover .search-field {
			border-color: transparent;
			background: var(--hover);
			color: var(--text);
		}
		.search-label {
			position: absolute;
			width: 1px;
			height: 1px;
			overflow: hidden;
			clip: rect(0, 0, 0, 0);
		}
		.search-keys {
			display: none;
		}
	}

	.topbar-actions {
		display: flex;
		flex: none;
		align-items: center;
		gap: 8px;
	}

	/* Quick support: bordered secondary button matching mock-up */
	.quick-support-btn {
		display: inline-flex;
		flex: none;
		align-items: center;
		justify-content: center;
		gap: 6px;
		min-height: 32px;
		padding: 0 10px;
		border: 1px solid var(--border);
		border-radius: var(--radius);
		background: var(--bg);
		color: var(--text);
		font: inherit;
		font-size: var(--text-sm);
		font-weight: var(--control-weight);
		line-height: var(--control-leading);
		white-space: nowrap;
		cursor: pointer;
		transition:
			background-color var(--motion),
			border-color var(--motion);
	}
	.quick-support-btn:hover {
		background: var(--hover);
	}
	.quick-support-btn > :global(.material-icons) {
		font-size: 16px;
	}

	.menu-btn,
	.help-btn {
		display: inline-flex;
	}

	/* Phone top bar */
	.shell-topbar.is-phone {
		--icon-btn-size: 44px;
		gap: 8px;
		padding-inline: 12px;
	}
	.phone-nav-btn {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		min-width: 0;
		min-height: 44px;
		padding: 0 6px;
		border: 0;
		border-radius: var(--radius);
		background: transparent;
		color: var(--text);
		font: inherit;
		font-size: var(--text-base);
		font-weight: 600;
		cursor: pointer;
	}
	.phone-nav-btn:hover {
		background: var(--hover);
	}
	.phone-nav-label {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.phone-nav-btn :global(.phone-nav-chevron) {
		color: var(--text-muted);
		font-size: 18px;
	}
	.phone-actions {
		gap: 4px;
	}

	@media (max-width: 1099px) {
		.shell-topbar:not(.is-phone) {
			padding-inline: var(--space-3);
		}
		.quick-support-label {
			position: absolute;
			width: 1px;
			height: 1px;
			overflow: hidden;
			clip: rect(0, 0, 0, 0);
			white-space: nowrap;
		}
		.quick-support-btn {
			width: var(--icon-btn-size);
			height: var(--icon-btn-size);
			padding: 0;
			border-color: transparent;
		}
	}
	@media (pointer: coarse) {
		.search-keys {
			display: none;
		}
		.topbar-logo {
			min-width: 44px;
			min-height: 44px;
			justify-content: center;
		}
		.shell-topbar {
			--icon-btn-size: 44px;
		}
	}
</style>
