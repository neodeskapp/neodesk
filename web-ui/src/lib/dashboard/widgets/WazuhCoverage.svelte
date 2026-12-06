<script lang="ts">
	import { untrack } from 'svelte';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { agentsHref, coverageHref, type CoverageItem } from '#lib/integrations/wazuh/agents.ts';
	import { canListScopedDevices } from '#lib/integrations/wazuh/scoped-devices.ts';
	import { link } from '#lib/nav.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import States from '#lib/ui/States.svelte';
	import type { WidgetProps } from './types.ts';

	let { widget, data }: WidgetProps = $props();
	const uid = $props.id();
	const metrics: CoverageItem[] = ['linked', 'without_agent', 'disconnected', 'outdated'];
	const connection = $derived(data.wazuhConnections.length === 1 ? (data.wazuhConnections[0]?.id ?? '') : '');
	$effect(() => untrack(() => data.wantWazuh()));
</script>

<section class="section" aria-labelledby={uid}>
	<div class="section-head">
		<h2 id={uid}>{widget.title || t('wazuh_agents.coverage_widget')}</h2>
		<a href={link(agentsHref(connection))}>{t('wazuh_agents.agents')}</a>
	</div>
	{#if data.wazuhCounts}
		<ul>
			{#each metrics as metric (metric)}
				{@const count = formatNumber(data.wazuhCounts.reduce((sum, item) => sum + item[metric], 0))}
				<li>
					{#if metric !== 'without_agent' || data.wazuhConnections.some( (item) => canListScopedDevices(item, can) )}
						<a href={link(coverageHref(connection, metric))}
							><strong>{count}</strong> {t(`wazuh_agents.coverage_${metric}`)}</a
						>
					{:else}<strong>{count}</strong> {t(`wazuh_agents.coverage_${metric}`)}{/if}
				</li>
			{/each}
		</ul>
	{:else if data.wazuhFailed}
		<States kind="error" message={t('errors.server_error')} onretry={() => void data.loadWazuh()} />
	{:else}
		<States kind="loading" />
	{/if}
</section>

<style>
	ul {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: var(--space-3);
		padding: 0;
		margin: 0;
		list-style: none;
	}
	li strong {
		display: block;
		font-size: var(--text-xl);
		font-variant-numeric: tabular-nums;
	}
</style>
