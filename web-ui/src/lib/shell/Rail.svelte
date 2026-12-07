<!--
  The slim left rail on desktop (76 px): brand mark at top, area buttons
  (Support, Manage, Settings; hidden when the person has only one area),
  and Help + Account menu at the bottom. Hidden below 1100 px and on
  remote session pages where the rail folds into the drawer / phone
  bottom bar.
-->
<script lang="ts">
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { session } from '#lib/state/session.svelte.ts';
	import { theme } from '#lib/state/theme.svelte.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import AccountMenu from './AccountMenu.svelte';
	import type { BrandingExtras } from './api.ts';
	import BrandLogo from './BrandLogo.svelte';
	import { logoAddress, logoPicture } from './logo.ts';
	import type { NavModel } from './nav-model.ts';

	interface Props {
		model: NavModel;
		branding: BrandingExtras | null;
		helpOpen: boolean;
		helpId: string;
		helpButton?: HTMLButtonElement | null;
		onhelp: () => void;
	}

	let {
		model,
		branding,
		helpOpen,
		helpId,
		helpButton = $bindable(null),
		onhelp
	}: Props = $props();

	const appName = $derived(session.appName);
	const OTHER_LOGOS = new Set(['text', 'svg', 'image', 'icon']);
	const logoType = $derived(branding?.logoType || session.raw?.branding.logoType || 'default');
	const svgSrc = $derived(
		branding?.logoSvg && /^\s*<svg[\s>]/i.test(branding.logoSvg)
			? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(branding.logoSvg)}`
			: ''
	);
	const imgSrc = $derived(logoAddress(branding?.logoUrl));
	const dark = $derived(theme.shown === 'dark');
</script>

<aside class="shell-rail" aria-label={tf('nav.rail', 'Console navigation')}>
	<a class="rail-brand" href={link('/')} title={appName}>
		{#if !OTHER_LOGOS.has(logoType)}
			<BrandLogo mark name={appName} />
		{:else if logoType === 'text' && branding?.logoText}
			<span class="rail-monogram" aria-hidden="true">{branding.logoText.trim().slice(0, 2).toUpperCase()}</span>
		{:else if logoType === 'svg' && svgSrc}
			<img class="rail-logo-img" src={logoPicture(svgSrc, branding?.logoDarkUrl, dark)} alt="" />
		{:else if logoType === 'image' && imgSrc}
			<img class="rail-logo-img" src={logoPicture(imgSrc, branding?.logoDarkUrl, dark)} alt="" />
		{:else if logoType === 'icon' || branding}
			<Icon name={branding?.logoIcon || 'dns'} class="rail-logo-icon" />
		{:else}
			<BrandLogo mark name={appName} />
		{/if}
		<span class="sr-only">{appName}</span>
	</a>

	{#if model.showAreaRail}
		<nav class="rail-areas" aria-label={tf('nav.areas', 'Areas')}>
			{#each model.areas as area (area.id)}
				<a
					class={['rail-item', area.active && 'is-active']}
					href={link(area.href)}
					aria-current={area.active ? 'true' : undefined}
				>
					<Icon name={area.icon} class="rail-item-icon" />
					<span class="rail-item-label">{area.text}</span>
				</a>
			{/each}
		</nav>
	{/if}

	<div class="rail-foot">
		<button
			bind:this={helpButton}
			type="button"
			class="rail-icon-btn"
			aria-label={t('nav.help')}
			title={t('nav.help')}
			aria-haspopup="dialog"
			aria-expanded={helpOpen}
			aria-controls={helpOpen ? helpId : undefined}
			onclick={onhelp}
		>
			<Icon name="menu_book" />
		</button>
		<AccountMenu placement="beside" rail />
	</div>
</aside>

<style>
	.shell-rail {
		position: sticky;
		top: var(--viewing-banner-h, 0px);
		z-index: 2;
		display: flex;
		flex: none;
		flex-direction: column;
		align-items: center;
		box-sizing: border-box;
		width: var(--rail-w);
		height: calc(100vh - var(--viewing-banner-h, 0px));
		height: calc(100dvh - var(--viewing-banner-h, 0px));
		padding: 0 6px 12px;
		border-inline-end: 1px solid var(--rule);
		background: var(--rail-bg);
		color: var(--text);
	}
	.rail-brand {
		display: grid;
		flex: none;
		place-items: center;
		width: 100%;
		height: var(--topbar-h);
		color: var(--text);
		text-decoration: none;
	}
	.rail-brand:focus-visible {
		outline-offset: -4px;
		border-radius: var(--radius);
	}
	.rail-brand :global(.brand-logo-mark) {
		width: 26px;
		height: 26px;
	}
	.rail-logo-img {
		display: block;
		max-width: 48px;
		height: 26px;
		object-fit: contain;
	}
	.rail-brand :global(.rail-logo-icon) {
		color: var(--accent);
		font-size: 24px;
	}
	.rail-monogram {
		display: inline-grid;
		place-items: center;
		width: 30px;
		height: 30px;
		border-radius: var(--radius);
		background: var(--accent-tint);
		color: var(--accent);
		font-size: var(--text-xs);
		font-weight: 700;
		letter-spacing: -0.02em;
	}
	.rail-areas {
		display: flex;
		flex-direction: column;
		gap: 4px;
		width: 100%;
		padding-top: 8px;
	}
	.rail-item {
		position: relative;
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: 3px;
		width: 100%;
		min-height: 52px;
		padding: 6px 2px;
		border-radius: var(--radius);
		color: var(--text-muted);
		font-size: 11px;
		font-weight: 500;
		line-height: 14px;
		text-align: center;
		text-decoration: none;
		transition:
			background-color var(--motion),
			color var(--motion);
	}
	.rail-item:hover {
		background: var(--hover);
		color: var(--text);
		text-decoration: none;
	}
	.rail-item:focus-visible {
		outline-offset: -2px;
	}
	.rail-item[aria-current='true'] {
		background: var(--bg);
		color: var(--text);
		font-weight: 600;
		box-shadow: inset 0 0 0 1px var(--rule);
	}
	.rail-item[aria-current='true']::before {
		content: '';
		position: absolute;
		inset-inline-start: -6px;
		top: 10px;
		bottom: 10px;
		width: 3px;
		border-start-end-radius: 2px;
		border-end-end-radius: 2px;
		background: var(--accent);
	}
	.rail-item :global(.rail-item-icon) {
		font-size: 20px;
	}
	.rail-item-label {
		max-width: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.rail-foot {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 8px;
		width: 100%;
		margin-top: auto;
	}
	.rail-icon-btn {
		display: grid;
		place-items: center;
		width: 38px;
		height: 38px;
		padding: 0;
		border: 0;
		border-radius: var(--radius);
		background: transparent;
		color: var(--text-muted);
		cursor: pointer;
		transition:
			background-color var(--motion),
			color var(--motion);
	}
	.rail-icon-btn:hover {
		background: var(--hover);
		color: var(--text);
	}
	.rail-icon-btn[aria-expanded='true'] {
		background: var(--bg);
		color: var(--text);
		box-shadow: inset 0 0 0 1px var(--rule);
	}
	.rail-icon-btn :global(.material-icons) {
		font-size: 20px;
	}
	@media (forced-colors: active) {
		.rail-item[aria-current='true'] {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
		.rail-item[aria-current='true']::before {
			background: Highlight;
		}
	}
</style>
