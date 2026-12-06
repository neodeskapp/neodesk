<script lang="ts">
	import type { DeviceAgents } from '#lib/api/wazuh.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import AgentStatus from '#lib/integrations/wazuh/AgentStatus.svelte';
	import Time from '#lib/ui/Time.svelte';
	import { agentsHref, wazuhDashboardHref } from '#lib/integrations/wazuh/agents.ts';
	import { link } from '#lib/nav.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import Facts from '#lib/ui/Facts.svelte';

	let {
		id,
		agents,
		onreview
	}: { id: string; agents: DeviceAgents['agents']; onreview: (href: string) => void } = $props();
	const reviewHref = $derived(link(agentsHref('', { view: 'suggestions', device: id })));
</script>

{#if !agents.length}
	<div class="unlinked">
		<p>{t('wazuh_agents.no_link')}</p>
		{#if can('server.config')}
			<a
				href={reviewHref}
				onclick={(event) => {
					if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
					event.preventDefault();
					onreview(reviewHref);
				}}>{t('wazuh_agents.review_device')}</a
			>
		{/if}
	</div>
{:else}
	{#each agents as agent (`${agent.connection_id}:${agent.agent_id}`)}
		{@const dashboard = wazuhDashboardHref(agent.dashboard_url, agent.agent_id)}
		{#snippet state()}<AgentStatus status={agent.status} />{/snippet}
		{#snippet version()}
			{agent.version || '—'}
			{#if agent.outdated}<span class="version-note">{t('wazuh_agents.older')}</span>{/if}
		{/snippet}
		{#snippet contact()}<Time value={agent.last_keepalive_at || null} seconds />{/snippet}
		{#snippet linked()}
			{t(`wazuh_agents.link_${agent.link_kind}`)}
			{#if agent.linked_by}<span class="version-note">{t('wazuh_agents.by', { name: agent.linked_by })}</span
				>{/if}
		{/snippet}
		{#snippet groups()}
			<span class="truncate" title={agent.groups.join(', ')}>
				{agent.groups.slice(0, 2).join(', ') || '—'}{#if agent.groups.length > 2}
					{t('customfields.tags_more_values', { count: formatNumber(agent.groups.length - 2) })}{/if}
			</span>
		{/snippet}
		<section class="agent-details">
			<h3 class="truncate agent-name" title={agent.name || agent.agent_id}>{agent.name || agent.agent_id}</h3>
			<Facts
				items={[
					{ label: t('wazuh_agents.agent_id'), value: agent.agent_id },
					{ label: t('wazuh_agents.state'), value: state },
					{ label: t('wazuh.version'), value: version },
					{ label: t('wazuh_agents.groups'), value: groups },
					{ label: t('wazuh_agents.last_contact'), value: contact },
					{ label: t('wazuh_agents.link'), value: linked },
					{ label: t('wazuh_agents.connection'), value: agent.connection_name }
				]}
			/>
			{#if dashboard}<a href={dashboard} target="_blank" rel="noopener noreferrer"
					>{t('wazuh_agents.open_dashboard')}</a
				>{/if}
		</section>
	{/each}
{/if}

<style>
	.unlinked {
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.truncate {
		display: block;
		max-inline-size: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.agent-details {
		display: grid;
		min-width: 0;
		gap: var(--space-3);
	}
	.agent-name {
		margin: 0;
		font-size: var(--text-md);
	}
	p {
		margin: 0 0 var(--space-2);
	}
	.version-note {
		display: block;
		color: var(--text-secondary);
	}
</style>
