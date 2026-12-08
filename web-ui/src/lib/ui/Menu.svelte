<!--
  The popup list of a menu (components.css "Menus"). Usually opened by a
  MenuButton; use it alone only for menus opened some other way.

  Items: MenuItem, MenuDivider. Arrow keys move (and wrap), Home and End
  jump, a letter moves to the next item starting with it; Escape closes and
  returns focus to the opener, Tab and a click outside close. Only one popup
  is open at a time (openPopup).

  Placement: fixed to the viewport at coordinates measured on open, below
  `anchor` with its start edge on the anchor's start edge (`align="start"`)
  or its end edge on the anchor's end edge (`align="end"`, row menus, so
  the menu opens towards the start of the row). With `at` (a right-click)
  it opens from that viewport point instead, start edge at the pointer.
  It flips above when there
  is not enough room below and stays inside the viewport, also in RTL. The
  menu stays in the DOM right after its button rather than in <body>: Tab
  order and the reading order follow the button, and a menu inside a sheet
  stays inside the sheet's focus trap and aria-modal tree. Fixed
  positioning escapes the overflow of a scrolling table; the coordinates
  are corrected when an ancestor's transform moves the fixed origin, and
  re-measured on scroll and resize.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { untrack } from 'svelte';
	import { openPopup } from './popups.svelte.ts';
	import { menuItems, setMenu } from './menu.ts';

	interface Props {
		open?: boolean;
		/** The element the menu opens from; clicks on it don't count as outside */
		anchor: HTMLElement | null;
		align?: 'start' | 'end';
		/** 'vertical' opens below/above anchor; 'beside' opens next to the rail at its end edge */
		placement?: 'vertical' | 'beside';
		/** A viewport point to open from instead of the anchor's box (a right-click) */
		at?: { x: number; y: number } | null;
		/** Where focus goes on open; "checked": the checked item of a choice (the first without one) */
		initialFocus?: 'first' | 'last' | 'menu' | 'checked';
		id?: string;
		labelledby?: string;
		label?: string;
		class?: string;
		/** Called after the menu closed; returnFocus: focus belongs back on the opener */
		onclose?: (returnFocus: boolean) => void;
		children: Snippet;
	}

	let {
		open = $bindable(false),
		anchor,
		align = 'start',
		placement = 'vertical',
		at = null,
		initialFocus = 'first',
		id,
		labelledby,
		label,
		class: cls = '',
		onclose,
		children
	}: Props = $props();

	/** Gap to the anchor (--space-1) and the least distance to the viewport edge */
	const GAP = 4;
	const EDGE = 8;

	let menu = $state<HTMLElement | null>(null);
	let up = $state(false);

	function close(returnFocus: boolean) {
		if (!open) return;
		open = false;
		onclose?.(returnFocus);
	}

	setMenu({ close });

	function place(el: HTMLElement) {
		if (!anchor) return;
		el.style.maxHeight = '';
		const a = at ? { left: at.x, right: at.x, top: at.y, bottom: at.y } : anchor.getBoundingClientRect();
		const gap = at ? 0 : GAP;
		const edge = at ? 'start' : align;
		const vw = document.documentElement.clientWidth || window.innerWidth;
		const vh = window.innerHeight;
		const w = el.offsetWidth;
		let h = el.offsetHeight;
		const rtl = getComputedStyle(anchor).direction === 'rtl';
		let left: number;
		let top: number;
		if (placement === 'beside' && !at) {
			const sideGap = 8;
			left = rtl ? a.left - sideGap - w : a.right + sideGap;
			left = Math.max(EDGE, Math.min(left, vw - w - EDGE));
			const maxRoom = Math.max(vh - 2 * EDGE, 0);
			if (h > maxRoom) {
				h = maxRoom;
				el.style.maxHeight = `${h}px`;
			}
			top = Math.max(EDGE, Math.min(a.bottom - h, vh - h - EDGE));
			up = true;
		} else {
			// The anchor's left edge is its start edge in LTR and its end edge in RTL
			left = (edge === 'start') !== rtl ? a.left : a.right - w;
			left = Math.max(EDGE, Math.min(left, vw - w - EDGE));
			const below = vh - a.bottom - gap - EDGE;
			const above = a.top - gap - EDGE;
			const flip = h > below && above > below;
			const room = flip ? above : below;
			if (h > room) {
				h = Math.max(room, 0);
				el.style.maxHeight = `${h}px`;
			}
			top = flip ? a.top - gap - h : a.bottom + gap;
			up = flip;
		}
		el.style.left = `${left}px`;
		el.style.top = `${top}px`;
		// A transformed ancestor makes the fixed origin its own box: correct for it
		const r = el.getBoundingClientRect();
		const dx = r.left - left;
		const dy = r.top - top;
		if (dx || dy) {
			el.style.left = `${left - dx}px`;
			el.style.top = `${top - dy}px`;
		}
	}

	function move(el: HTMLElement, event: KeyboardEvent) {
		const list = menuItems(el);
		const n = list.length;
		const active = document.activeElement;
		const i = active instanceof HTMLElement ? list.indexOf(active) : -1;
		let next: HTMLElement | undefined;
		switch (event.key) {
			case 'Escape':
				event.preventDefault();
				event.stopPropagation();
				close(true);
				return;
			case 'Tab':
				close(false);
				return;
			case 'ArrowDown':
				next = list[(i + 1) % n];
				break;
			case 'ArrowUp':
				next = list[i < 0 ? n - 1 : (i - 1 + n) % n];
				break;
			case 'Home':
			case 'PageUp':
				next = list[0];
				break;
			case 'End':
			case 'PageDown':
				next = list[n - 1];
				break;
			default:
				next = typeahead(list, i, event);
		}
		if (next) {
			event.preventDefault();
			next.focus();
		}
	}

	/** A letter moves to the next item whose label starts with it (pressing it again cycles) */
	function typeahead(list: HTMLElement[], i: number, event: KeyboardEvent): HTMLElement | undefined {
		if (event.key.length !== 1 || event.key === ' ' || event.ctrlKey || event.metaKey || event.altKey) return;
		const key = event.key.toLocaleLowerCase();
		// The label only: the icon's text is a ligature name ("edit", "sell")
		const labelOf = (el: HTMLElement) =>
			(el.querySelector('.menu-item-label')?.textContent ?? '').trim().toLocaleLowerCase();
		const n = list.length;
		for (let k = 1; k <= n; k++) {
			const el = list[(i + k + n) % n];
			if (el && labelOf(el).startsWith(key)) return el;
		}
		return undefined;
	}

	// Another right-click while open moves the menu to the new point
	$effect(() => {
		void at;
		const el = menu;
		if (open && el) untrack(() => place(el));
	});

	$effect(() => {
		const el = menu;
		if (!open || !el) return;
		return untrack(() => {
			const release = openPopup(() => close(false));
			place(el);
			const list = menuItems(el);
			const checked =
				initialFocus === 'checked'
					? list.find((item) => item.getAttribute('aria-checked') === 'true')
					: undefined;
			const first =
				initialFocus === 'last'
					? list.at(-1)
					: initialFocus === 'first' || initialFocus === 'checked'
						? (checked ?? list[0])
						: undefined;
			(first ?? el).focus();

			const outside = (e: Event) => {
				const target = e.target as Node | null;
				if (target && (el.contains(target) || anchor?.contains(target))) return;
				close(false);
			};
			const keydown = (e: KeyboardEvent) => move(el, e);
			// The page or a scroll box around the anchor moved; the menu's own
			// scrolling is not a reason (placing resets its height and so its scroll)
			const reposition = (e: Event) => {
				if (e.type === 'scroll' && e.target instanceof Node && el.contains(e.target)) return;
				place(el);
			};
			document.addEventListener('pointerdown', outside, true);
			el.addEventListener('keydown', keydown);
			window.addEventListener('resize', reposition);
			window.addEventListener('scroll', reposition, true);
			return () => {
				document.removeEventListener('pointerdown', outside, true);
				el.removeEventListener('keydown', keydown);
				window.removeEventListener('resize', reposition);
				window.removeEventListener('scroll', reposition, true);
				release();
			};
		});
	});
</script>

{#if open}
	<div
		bind:this={menu}
		{id}
		class={['menu', !at && align === 'end' && 'menu-end', up && 'menu-up', cls]}
		role="menu"
		aria-labelledby={labelledby}
		aria-label={label}
		tabindex="-1"
	>
		{@render children()}
	</div>
{/if}

<style>
	/* top and left are viewport coordinates that place() sets (physical on
	   purpose: they are measured, and RTL is handled there) */
	.menu {
		position: fixed;
		top: 0;
		left: 0;
		z-index: var(--layer-menu);
		box-sizing: border-box;
		min-width: 180px;
		max-width: calc(100vw - 16px);
		padding: var(--space-1) 0;
		overflow-y: auto;
		overscroll-behavior: contain;
		border: 1px solid var(--rule);
		border-radius: var(--radius);
		background: var(--bg-float);
		box-shadow: var(--shadow-float);
		color: var(--text);
		text-align: start;
	}
	.menu:focus {
		outline: none;
	}
	/* In a menu with icons, items without one keep the labels aligned (a
	   checkbox item's box takes the icon's place) */
	.menu:has(:global(.material-icons))
		:global(.menu-item:not(:has(.material-icons)):not([role='menuitemcheckbox'])::before) {
		content: '';
		width: 20px;
		flex-shrink: 0;
	}
</style>
