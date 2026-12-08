<!--
  Phone bottom bar (<= 767 px): the rail's areas (Support, Manage, Settings).
  Not rendered when the account has only one area or on a remote session page.
-->
<script lang="ts">
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import type { NavModelArea } from './nav-model.ts';

	interface Props {
		areas: NavModelArea[];
	}

	let { areas }: Props = $props();
</script>

<nav class="bottom-nav" aria-label={t('mobile_nav.label')}>
	{#each areas as area (area.id)}
		<a
			href={link(area.href)}
			class={['bottom-item', area.active && 'active']}
			aria-current={area.active ? 'true' : undefined}
		>
			<Icon name={area.icon} />
			<span>{area.text}</span>
		</a>
	{/each}
</nav>

<style>
	.bottom-nav {
		display: none;
	}
	@media (max-width: 767px) {
		.bottom-nav {
			position: fixed;
			inset-inline: 0;
			bottom: 0;
			z-index: 40;
			display: grid;
			grid-auto-flow: column;
			grid-auto-columns: 1fr;
			padding-bottom: env(safe-area-inset-bottom, 0px);
			border-top: 1px solid var(--rule);
			background: var(--rail-bg);
		}
	}
	.bottom-item {
		position: relative;
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: 2px;
		min-width: 0;
		min-height: var(--bottom-nav-h);
		padding: 4px 2px;
		color: var(--text-muted);
		font-size: 11px;
		font-weight: 500;
		text-decoration: none;
	}
	.bottom-item:hover {
		color: var(--text);
		text-decoration: none;
	}
	.bottom-item:focus-visible {
		outline-offset: -2px;
	}
	.bottom-item.active {
		color: var(--accent);
		font-weight: 600;
	}
	.bottom-item > :global(.material-icons) {
		font-size: 20px;
	}
	@media (forced-colors: active) {
		.bottom-item.active {
			border-top: 2px solid Highlight;
			color: Highlight;
		}
	}
</style>
