<!--
  The demo's bar at the top of every page (builds with ND_DEMO=1): says
  that nothing leaves the browser, starts over with Reset demo and links
  to the website. Its height is --viewing-banner-h, like the Sign in as
  bar, so the top bar and the sidebar stay below it.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Icon from '#lib/ui/Icon.svelte';
	import { resetDemo } from './reset.ts';

	let bar = $state<HTMLElement | null>(null);
	const site = 'https://neode.sk';

	onMount(() => {
		const root = document.documentElement;
		const observer = new ResizeObserver(() => {
			root.style.setProperty('--viewing-banner-h', `${bar?.offsetHeight ?? 0}px`);
		});
		if (bar) observer.observe(bar);
		return () => {
			observer.disconnect();
			root.style.removeProperty('--viewing-banner-h');
		};
	});
</script>

<div class="demo-banner" bind:this={bar} role="region" aria-label={tf('demo.label', 'Demo')}>
	<Icon name="info" />
	<p class="demo-text">
		<strong>{tf('demo.banner', 'NeoDesk demo')}</strong>
		<span
			>{tf(
				'demo.banner_detail',
				'Try anything: your changes stay in this browser and nothing is sent anywhere.'
			)}</span
		>
	</p>
	<div class="demo-actions">
		<Button size="sm" onclick={resetDemo}>{tf('demo.reset', 'Reset demo')}</Button>
		<a class="demo-site" href={site} target="_blank" rel="noopener noreferrer"
			>{tf('demo.get', 'Get NeoDesk')}</a
		>
	</div>
</div>

<style>
	.demo-banner {
		position: sticky;
		top: 0;
		z-index: calc(var(--layer-topbar) + 1);
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
		padding: var(--space-1) var(--page-pad);
		background: var(--bg-subtle);
		border-bottom: 2px solid var(--accent);
		color: var(--text);
		font-size: var(--text-sm);
	}
	.demo-text {
		display: flex;
		flex-wrap: wrap;
		gap: 0 var(--space-2);
		flex: 1 1 16rem;
		min-width: 0;
		margin: 0;
	}
	.demo-text span {
		color: var(--text-muted);
	}
	.demo-actions {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		margin-inline-start: auto;
	}
	.demo-site {
		font-weight: 600;
	}
</style>
