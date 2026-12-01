<!--
  The "Powered by NeoDesk" badge at the bottom of a page outside the
  console. Shown when the server says so (custom branding mode, see
  powered-by.ts) and the route carries it.

  The badge is the brand's own file, used as it is: its own colours, never
  the server's accent; the light file on a light page and the dark file on
  a dark one; 48 px high with clear space around it; nothing drawn behind
  or around it. "Powered by" in the image stays English, the alternative
  text is translated.

  While it is shown, --powered-by-h on <html> is the height it takes, so
  pages that fill the window (min-height: 100dvh) leave room for it.
-->
<script lang="ts">
	import { asset } from '$app/paths';
	import { page } from '$app/state';
	import { tf } from '#lib/i18n/i18n.svelte.ts';
	import { theme } from '#lib/state/theme.svelte.ts';
	import {
		POWERED_BY_HEIGHT,
		POWERED_BY_URL,
		POWERED_BY_WIDTH,
		poweredByShown,
		routeCarriesBadge
	} from './powered-by.ts';
	import { badgeState } from './badge.svelte.ts';

	// An error page that shows the console shell carries no badge (badge.svelte.ts)
	const shown = $derived(poweredByShown() && routeCarriesBadge(page.route?.id) && !badgeState.insideConsole);
	const src = $derived(
		theme.shown === 'dark' ? asset('img/powered-by-on-dark.svg') : asset('img/powered-by-on-light.svg')
	);

	$effect(() => {
		const root = document.documentElement;
		if (shown) root.setAttribute('data-powered-by', '');
		else root.removeAttribute('data-powered-by');
		return () => root.removeAttribute('data-powered-by');
	});
</script>

{#if shown}
	<footer class="powered-by-badge">
		<a href={POWERED_BY_URL} target="_blank" rel="noopener noreferrer">
			<img
				{src}
				alt={tf('branding.powered_by_neodesk', 'Powered by NeoDesk')}
				width={POWERED_BY_WIDTH}
				height={POWERED_BY_HEIGHT}
			/>
		</a>
	</footer>
{/if}

<style>
	/* 48 px of badge with 24 px above and below: more than the circle's
	   radius (18 px) of clear space the brand asks for */
	:global(:root[data-powered-by]) {
		--powered-by-h: 96px;
	}
	.powered-by-badge {
		display: flex;
		justify-content: center;
		box-sizing: border-box;
		height: var(--powered-by-h, 96px);
		padding: 24px var(--space-4);
		background: var(--bg);
	}
	.powered-by-badge a {
		display: block;
		line-height: 0;
		border-radius: var(--radius-sm);
	}
	.powered-by-badge img {
		display: block;
		width: 188px;
		height: 48px;
	}
</style>
