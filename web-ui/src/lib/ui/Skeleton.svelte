<!--
  Placeholder bars for content that is still loading: grey lines in the
  shape of text, so the page keeps its layout instead of jumping from a
  sentence to the content. Only shapes: the bars are hidden from screen
  readers, the component around them names the loading (States, Table).

  The bars fade in after a short wait, so a fast answer never flashes
  them, and pulse slowly. Both follow --motion: with less motion the bars
  appear without fading and stand still.
-->
<script lang="ts">
	interface Props {
		/** Number of bars, one per line */
		lines?: number;
		/** Widths in percent, repeated over the lines */
		widths?: readonly number[];
		/** One bar inline, as high as the text around it (a table cell) */
		inline?: boolean;
		class?: string;
	}

	const WIDTHS = [72, 48, 60, 36, 54] as const;

	let { lines = 3, widths = WIDTHS, inline = false, class: cls = '' }: Props = $props();

	const bars = $derived(
		Array.from({ length: Math.max(1, lines) }, (_, i) => widths[i % widths.length] ?? 60)
	);
</script>

<span class={['skeleton', inline && 'is-inline', cls]} aria-hidden="true">
	{#each bars as w, i (i)}
		<span class="skeleton-bar" style:width="{w}%"></span>
	{/each}
</span>

<style>
	.skeleton {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		width: 100%;
		animation: skeleton-in var(--motion) ease-out 200ms both;
	}
	.skeleton.is-inline {
		display: inline-flex;
		vertical-align: middle;
	}

	.skeleton-bar {
		display: block;
		height: 0.75em;
		max-width: 100%;
		border-radius: var(--radius-sm);
		background: var(--hover);
		/* About 1.4 s a pulse; none when --motion is 0 */
		animation: skeleton-pulse calc(var(--motion) * 12) ease-in-out infinite alternate;
	}

	@keyframes skeleton-in {
		from {
			opacity: 0;
		}
		to {
			opacity: 1;
		}
	}
	@keyframes skeleton-pulse {
		from {
			opacity: 1;
		}
		to {
			opacity: 0.5;
		}
	}
</style>
