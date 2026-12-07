<!--
  A point in time (GUIDE section 10) as <time datetime>. Relative ("3h ago")
  up to a week, with the full date and time in the tooltip and for screen
  readers; older, the date itself. The relative text refreshes once a minute
  (one shared clock, paused while the tab is hidden).
  relative={false}: the date and time, for expiry or "created on"; kind
  'date' shows the day alone, 'time' the time alone; seconds adds them
  (logs, live views). timeZone: show it in
  that zone, named after it unless label={false}. empty: a word for no
  date ("Never"); without it a dash.
  wrapAtComma: where the page lets the time wrap, it breaks after a comma
  ("Nov 28, 2026, 14:03") and nowhere else, so a relative time ("23 hours
  ago") stays on one line in a column as narrow as its content.
-->
<script lang="ts">
	import { formatDate, formatDateTime, formatRelative, formatTime, parseDate } from '#lib/i18n/format.ts';
	import { minuteNow } from './clock.svelte.ts';
	import Empty from './Empty.svelte';

	interface Props {
		value: unknown;
		relative?: boolean;
		relativeLocale?: string;
		kind?: 'date' | 'dateTime' | 'time';
		seconds?: boolean;
		timeZone?: string;
		label?: boolean;
		empty?: string;
		wrapAtComma?: boolean;
	}

	let {
		value,
		relative = true,
		relativeLocale,
		kind = 'dateTime',
		seconds = false,
		timeZone,
		label,
		empty,
		wrapAtComma = false
	}: Props = $props();

	const date = $derived(parseDate(value));
	const zone = $derived({ timeZone, label, seconds });
	const full = $derived(date ? formatDateTime(date, zone) : '');
	const shown = $derived(
		!date
			? ''
			: relative
				? formatRelative(date, { empty: '', now: minuteNow(), locale: relativeLocale })
				: kind === 'date'
					? formatDate(date, zone)
					: kind === 'time'
						? formatTime(date, zone)
						: full
	);
	/** Spaces that don't break, but after a comma */
	const text = $derived(wrapAtComma ? shown.replace(/\s/g, '\u00a0').replace(/,\u00a0/g, ', ') : shown);
</script>

{#if date}
	<time class="time" datetime={date.toISOString()} title={full}
		>{text}{#if shown !== full}<span class="sr-only">{` (${full})`}</span>{/if}</time
	>
{:else}
	<Empty word={empty} />
{/if}

<style>
	.time {
		font-variant-numeric: tabular-nums;
		white-space: nowrap;
	}
</style>
