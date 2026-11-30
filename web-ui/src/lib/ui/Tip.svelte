<!--
  An explanation that a title attribute would only show to a mouse
  (WCAG 1.3.1, 1.4.13): the content takes focus, and a tooltip opens on
  focus and on hover. It stays while the pointer is on it, Escape closes
  it, and screen readers hear it as the content's description. Used by
  Status and Tag; `class` goes on the focusable wrapper, so it can be the
  component's own root. The box opens below, at the content's start, and
  at its end instead when it would cross the end of the area that clips it
  (a table's scroll box, else the window): a tag in a table's last column
  keeps its text in view.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';

	let { text, class: cls = '', children }: { text: string; class?: string; children: Snippet } = $props();

	const id = $props.id();
	let open = $state(false);
	let box = $state<HTMLElement | null>(null);
	let flip = $state(false);

	/** The nearest ancestor that clips what overflows it, else the window */
	function clipOf(el: HTMLElement): { left: number; right: number } {
		for (let p = el.parentElement; p; p = p.parentElement) {
			const o = getComputedStyle(p);
			if (/(auto|scroll|hidden|clip)/.test(o.overflowX)) {
				const r = p.getBoundingClientRect();
				if (r.width > 0) return { left: r.left, right: r.right };
			}
		}
		return { left: 0, right: document.documentElement.clientWidth || window.innerWidth };
	}

	// Measured once the box shows at the start side; a closed box goes back there
	$effect(() => {
		if (!open || !box) {
			flip = false;
			return;
		}
		const el = box;
		const rtl = getComputedStyle(el).direction === 'rtl';
		const r = el.getBoundingClientRect();
		const clip = clipOf(el);
		flip = rtl ? r.left < clip.left : r.right > clip.right;
	});

	function onkeydown(e: KeyboardEvent) {
		if (e.key !== 'Escape' || !open) return;
		// Only the tooltip closes, not a sheet or dialog around it
		e.stopPropagation();
		open = false;
	}
</script>

<!-- Text that takes focus so its tooltip opens from the keyboard too; it does nothing on Enter -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_static_element_interactions -->
<span
	class={['tip', cls]}
	tabindex="0"
	aria-describedby={id}
	onfocus={() => (open = true)}
	onblur={() => (open = false)}
	onpointerenter={() => (open = true)}
	onpointerleave={() => (open = false)}
	{onkeydown}
	>{@render children()}<span
		class={['tip-box', flip && 'tip-end']}
		role="tooltip"
		{id}
		hidden={!open}
		bind:this={box}>{text}</span
	></span
>

<style>
	.tip {
		position: relative;
	}
	.tip-box {
		position: absolute;
		top: calc(100% + var(--space-1));
		inset-inline-start: 0;
		z-index: var(--layer-toast);
		box-sizing: border-box;
		width: max-content;
		max-width: min(320px, 80vw);
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--rule);
		border-radius: var(--radius-sm);
		background: var(--bg-float);
		box-shadow: var(--shadow-float);
		color: var(--text);
		font-size: var(--text-sm);
		font-weight: 400;
		line-height: 1.4;
		white-space: normal;
		text-align: start;
	}
	.tip-box.tip-end {
		inset-inline-start: auto;
		inset-inline-end: 0;
	}
	.tip-box[hidden] {
		display: none;
	}
</style>
