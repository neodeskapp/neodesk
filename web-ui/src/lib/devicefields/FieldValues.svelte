<!--
  A device's field values, read-only and compact: one line per value,
  name and value, wrapping at word ends (a table cell, a ticket's facts). A
  link opens in a new tab; restricted values carry a small marker. `max`
  shows that many and says how many more there are; the device page has
  them all. Nothing is drawn without a value.
-->
<script lang="ts">
	import { formatNumber } from '#lib/i18n/format.ts';
	import { tf } from '#lib/i18n/i18n.svelte.ts';
	import type { ShownValue } from './model.ts';

	interface Props {
		values: readonly ShownValue[];
		max?: number;
		class?: string;
	}

	let { values, max = 0, class: cls = '' }: Props = $props();

	const shown = $derived(max > 0 ? values.slice(0, max) : values);
	const more = $derived(values.length - shown.length);
</script>

{#if values.length}
	<dl class={['field-values', cls]}>
		{#each shown as v (v.key)}
			<div class="fv">
				<dt>{v.label}</dt>
				<dd>
					{#if v.href}<a
							href={v.href}
							target="_blank"
							rel="noopener noreferrer"
							onclick={(e) => e.stopPropagation()}>{v.text}</a
						>{:else}{v.text}{/if}{#if v.restricted}<span
							class="fv-restricted"
							title={tf(
								'customfields.restricted_help',
								'Only accounts with the permission to see restricted device fields see this field.'
							)}>{tf('customfields.restricted', 'Restricted')}</span
						>{/if}
				</dd>
			</div>
		{/each}
		{#if more > 0}
			<div class="fv fv-more">
				{tf('customfields.more_fields', '{count} more on the device page', { count: formatNumber(more) })}
			</div>
		{/if}
	</dl>
{/if}

<style>
	/* One line per value, wrapping at word ends: it sits in narrow table cells too */
	.field-values {
		display: flex;
		flex-direction: column;
		margin: 0;
		font-size: var(--text-sm);
		min-width: 0;
	}
	.fv {
		display: block;
		min-width: 0;
		overflow-wrap: break-word;
	}
	dt,
	dd {
		display: inline;
	}
	dt {
		color: var(--text-muted);
	}
	dt::after {
		content: ': ';
	}
	dd {
		margin: 0;
	}
	.fv-restricted {
		margin-inline-start: var(--space-1);
		padding: 0 var(--space-1);
		border: 1px solid var(--border);
		border-radius: var(--radius);
		color: var(--text-muted);
		white-space: nowrap;
	}
	.fv-more {
		color: var(--text-muted);
	}
</style>
