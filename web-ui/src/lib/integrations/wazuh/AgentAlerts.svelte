<!--
  A linked agent's alerts in the device's Security tab: the counts by
  level band for the last 24 hours and 7 days, from the device's own
  answer (no request of its own), and "Show all" for the paged list.
-->
<script lang="ts">
	import type { DeviceAlerts } from '#lib/api/wazuh-alerts.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import { bandCount, bands } from './alerts.ts';

	let { alerts, onopen }: { alerts: DeviceAlerts; onopen: (opener: HTMLElement) => void } = $props();
	const uid = $props.id();
</script>

<section aria-labelledby="{uid}-alerts">
	<header>
		<h4 id="{uid}-alerts">{t('wazuh_alerts.alerts')}</h4>
		{#if alerts.total_count > 0}
			<Button size="sm" onclick={(e) => onopen(e.currentTarget)}>{t('wazuh_state.show_all')}</Button>
		{/if}
	</header>
	{#if !alerts.importing}<p>{t('wazuh_alerts.device_import_off')}</p>{/if}
	{#if alerts.total_count === 0}
		<p>{t('wazuh_alerts.device_none')}</p>
	{:else}
		<table>
			<caption class="sr-only">{t('wazuh_alerts.by_level')}</caption>
			<thead>
				<tr>
					<th scope="col">{t('wazuh_alerts.level')}</th>
					<th scope="col">{t('wazuh_alerts.last_day')}</th>
					<th scope="col">{t('wazuh_alerts.last_week')}</th>
				</tr>
			</thead>
			<tbody>
				{#each bands as band (band)}
					<tr>
						<th scope="row">{t(`wazuh_alerts.band_${band}`)}</th>
						<td>{formatNumber(bandCount(alerts.last_day, band))}</td>
						<td>{formatNumber(bandCount(alerts.last_week, band))}</td>
					</tr>
				{/each}
			</tbody>
		</table>
		<p class="bands">{t('wazuh_alerts.bands_help')}</p>
	{/if}
</section>

<style>
	section {
		display: grid;
		gap: var(--space-2);
		min-width: 0;
		overflow-wrap: anywhere;
		border-block-start: 1px solid var(--border);
		padding-block-start: var(--space-3);
	}
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2) var(--space-4);
	}
	h4,
	p {
		margin: 0;
	}
	p {
		color: var(--text-secondary);
	}
	table {
		border-collapse: collapse;
		inline-size: max-content;
		max-inline-size: 100%;
	}
	th,
	td {
		padding: var(--space-1) var(--space-4) var(--space-1) 0;
		text-align: start;
		font-variant-numeric: tabular-nums;
	}
	thead th,
	tbody th {
		color: var(--text-secondary);
		font-weight: 400;
	}
	td,
	thead th:not(:first-child) {
		text-align: end;
	}
	.bands {
		margin: 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
</style>
