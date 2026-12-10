<!--
  Device fields in a report: the fields to add as columns of the device
  lists (Devices and Security reports) and the field the Devices report
  groups its devices by. Offers the fields the account sees
  (GET /api/reports/device-fields); fields of several organizations with
  one key are one choice. Used on the Reports page and in a schedule.
-->
<script lang="ts">
	import type { ReportField } from '#lib/api/reports.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { fieldOptions } from '#lib/people/reports.ts';
	import Field from '#lib/ui/Field.svelte';
	import Select from '#lib/ui/Select.svelte';
	import RecordPicker from '#lib/ui/settings/RecordPicker.svelte';

	interface Props {
		fields: readonly ReportField[];
		/** The most columns a report shows */
		max: number;
		/** The keys of the columns, in the order of the fields */
		columns: string[];
		/** The key to group by, '' for none */
		groupBy: string;
		/** The sentence under the heading */
		note: string;
	}

	let { fields, max, columns = $bindable(), groupBy = $bindable(), note }: Props = $props();
	const uid = $props.id();

	const options = $derived(fieldOptions(fields));
	const groupOptions = $derived([{ value: '', label: t('customfields.report_group_none') }, ...options]);
	const full = $derived(columns.length >= max);
</script>

<div class="field-picker" role="group" aria-labelledby="{uid}-label">
	<div>
		<p class="group-label" id="{uid}-label">{t('customfields.report_fields_title')}</p>
		<p class="hint" id="{uid}-note">{note}</p>
	</div>
	<div class="columns">
		<p class="sub-label" id="{uid}-columns-label">{t('customfields.report_columns')}</p>
		<RecordPicker
			id="{uid}-columns"
			legend={t('customfields.report_columns')}
			options={options.map((o) => ({ ...o, disabled: full && !columns.includes(o.value) }))}
			value={columns}
			describedby="{uid}-columns-hint"
			compact
			onchange={(list) => (columns = list.slice(0, max))}
		/>
		<p class="hint" id="{uid}-columns-hint" aria-live="polite">
			{full
				? t('customfields.report_columns_full', { count: formatNumber(max) })
				: t('customfields.report_columns_hint', { count: formatNumber(max) })}
		</p>
	</div>
	<Field
		label={t('customfields.report_group_by')}
		hint={t('customfields.report_group_by_hint')}
		width="medium"
	>
		{#snippet children(f)}
			<Select
				id={f.id}
				describedby={f.describedby}
				width={f.width}
				options={groupOptions}
				bind:value={groupBy}
			/>
		{/snippet}
	</Field>
</div>

<style>
	.field-picker {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		min-width: 0;
	}
	.group-label {
		margin: 0 0 var(--space-1);
		font-weight: var(--strong);
	}
	.sub-label {
		margin: 0 0 var(--space-1);
		color: var(--text-muted);
	}
	.hint {
		margin: 0;
		color: var(--text-muted);
		font-size: var(--text-sm);
	}
	.columns .hint {
		margin-top: var(--space-1);
	}
</style>
