<!--
  The session watermark over the picture: the name of the person
  connected, the time (updated every second) and the device ID, repeated
  across the screen at an angle. The device's rule turns it on
  (recording/watermark.ts); it has no control, takes no clicks and lets
  the pointer through to the screen. The recording draws the same lines
  into its frames.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { watermarkLines, type WatermarkInfo } from '#lib/remote/recording/watermark.ts';

	let { info, now = () => new Date() }: { info: WatermarkInfo; now?: () => Date } = $props();

	/** Copies of the lines: enough to cover a wide screen at the angle */
	const COPIES = 48;

	/** The clock: read again every second, so the shown time goes on */
	let tick = $state(0);
	const lines = $derived((void tick, watermarkLines(info, now())));

	onMount(() => {
		const timer = setInterval(() => tick++, 1000);
		return () => clearInterval(timer);
	});
</script>

<div class="watermark" aria-hidden="true" data-watermark>
	<div class="watermark-grid">
		{#each { length: COPIES }, i (i)}
			<div class="watermark-copy">
				{#each lines as line, j (j)}<span>{line}</span>{/each}
			</div>
		{/each}
	</div>
</div>

<style>
	.watermark {
		position: absolute;
		inset: 0;
		/* Over the screen and the display tiles, under the hints and sheets */
		z-index: 2;
		overflow: hidden;
		pointer-events: none;
		user-select: none;
	}
	.watermark-grid {
		position: absolute;
		inset: -50%;
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(18rem, 1fr));
		align-content: center;
		gap: 4rem 2rem;
		transform: rotate(-24deg);
	}
	.watermark-copy {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 0.15rem;
		/* Light text with a dark edge reads on dark and on light screens; the
		   picture stays black around it in both themes */
		color: rgba(255, 255, 255, 0.4);
		font-size: var(--text-sm);
		font-weight: 600;
		white-space: nowrap;
		text-shadow:
			0 0 2px rgba(0, 0, 0, 0.45),
			0 1px 1px rgba(0, 0, 0, 0.45);
	}
</style>
