<script lang="ts">
	import { getAgentCoverage, type Connection } from '#lib/api/wazuh.ts';
	import { poll } from '#lib/state/live.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import {
		activeAgentConnections,
		agentsHref,
		coverageConnection,
		coverageHref,
		coverageItems,
		type CoverageItem
	} from '#lib/integrations/wazuh/agents.ts';
	import { canListScopedDevices } from '#lib/integrations/wazuh/scoped-devices.ts';
	import { link } from '#lib/nav.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import States from '#lib/ui/States.svelte';
	import type { WidgetProps } from './types.ts';

	let { widget }: WidgetProps = $props();
	const uid = $props.id();
	const metrics: CoverageItem[] = ['linked', 'without_agent', 'disconnected', 'outdated'];
	let connection = $state.raw<Connection>();
	let counts = $state.raw<ReturnType<typeof coverageItems>>();
	let failed = $state(false);
	let loaded = $state(false);
	let retry = $state(0);
	const selected = $derived(widget.config?.connection);

	$effect(() => {
		void retry;
		const id = selected;
		const request = new AbortController();
		connection = undefined;
		counts = undefined;
		failed = false;
		loaded = false;
		const stop = poll(
			async () => {
				try {
					const next = coverageConnection(await activeAgentConnections(request.signal), id);
					const answer = next && coverageItems(await getAgentCoverage(next.id, request.signal));
					if (request.signal.aborted) return;
					connection = next;
					counts = answer;
					failed = false;
				} catch (error) {
					if (request.signal.aborted) return;
					failed = true;
					throw error;
				} finally {
					if (!request.signal.aborted) loaded = true;
				}
			},
			{ every: 60_000 }
		);
		return () => {
			request.abort();
			stop();
		};
	});
</script>

<section class="section" aria-labelledby={uid}>
	<div class="section-head">
		<h2 id={uid}>
			{widget.title || t('wazuh_agents.coverage_widget')}{#if connection}
				· {connection.name}{/if}
		</h2>
		{#if connection}<a href={link(agentsHref(connection.id))}>{t('wazuh_agents.agents')}</a>{/if}
	</div>
	{#if counts && connection}
		<ul>
			{#each metrics as metric (metric)}
				{@const count = formatNumber(counts[metric])}
				<li>
					{#if metric !== 'without_agent' || canListScopedDevices(connection, can)}
						<a href={link(coverageHref(connection.id, metric))}
							><strong>{count}</strong> {t(`wazuh_agents.coverage_${metric}`)}</a
						>
					{:else}<strong>{count}</strong> {t(`wazuh_agents.coverage_${metric}`)}{/if}
				</li>
			{/each}
		</ul>
	{:else if failed}
		<States kind="error" message={t('errors.server_error')} onretry={() => (retry += 1)} />
	{:else if loaded}
		<p>{t('wazuh_agents.connection_unavailable')}</p>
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
