<script lang="ts">
	import { untrack } from 'svelte';
	import {
		agentStates,
		changeAgentLink,
		isAgentReviewChanged,
		listAgents,
		type AgentFilters,
		type Connection,
		type WazuhAgent
	} from '#lib/api/wazuh.ts';
	import { i18n, t, tn } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can, canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import SearchField from '#lib/ui/SearchField.svelte';
	import Select from '#lib/ui/Select.svelte';
	import Table from '#lib/ui/Table.svelte';
	import { confirm } from '#lib/ui/dialogs.svelte.ts';
	import type { Column } from '#lib/ui/table.ts';
	import AgentLinkSheet from './AgentLinkSheet.svelte';
	import AgentPager from './AgentPager.svelte';
	import AgentStatus from './AgentStatus.svelte';
	import { canListScopedDevices } from './scoped-devices.ts';
	import Time from '#lib/ui/Time.svelte';
	import { agentFilters, agentPageSize } from './agents.ts';

	let { connection, filters }: { connection: Connection; filters: AgentFilters } = $props();
	let rows = $state.raw<WazuhAgent[]>([]);
	let loading = $state(true);
	let loadError = $state('');
	let error = $state('');
	let busy = $state(false);
	let offset = $state(0);
	let total = $state(0);
	let reload = $state(0);
	let selected = $state.raw<WazuhAgent>();
	let search = $state(untrack(() => filters.search ?? ''));
	let current = $state<AgentFilters>(untrack(() => ({ ...filters })));
	const all = $derived({ value: '', label: t('wazuh_agents.all') });
	const disabled = $derived(busy || connection.setup_running || connection.orphaned);
	const canManage = $derived(canWrite('server.config'));
	const columns = $derived<Column<WazuhAgent>[]>([
		{ id: 'name', label: t('wazuh_agents.name'), cell: name, primary: true },
		{ id: 'id', label: t('wazuh_agents.agent_id'), cell: agentId },
		{ id: 'status', label: t('wazuh_agents.state'), cell: status },
		{ id: 'version', label: t('wazuh.version'), cell: version },
		{ id: 'os', label: t('wazuh_agents.os'), cell: os },
		{ id: 'groups', label: t('wazuh_agents.groups'), cell: groups },
		{ id: 'contact', label: t('wazuh_agents.last_contact'), cell: contact },
		{ id: 'device', label: t('wazuh_agents.linked_device'), cell: device },
		{
			id: 'actions',
			visible: canManage,
			label: t('device_detail.tab_actions'),
			labelHidden: true,
			cell: actions,
			align: 'actions'
		}
	]);

	function apply(key: keyof AgentFilters, value: string) {
		const query = new URLSearchParams(
			Object.entries({ ...current, [key]: value }).filter(
				(entry): entry is [string, string] => typeof entry[1] === 'string'
			)
		);
		current = agentFilters(query);
		offset = 0;
	}

	$effect(() => {
		const value = search;
		const timer = setTimeout(() => {
			if ((current.search ?? '') !== value.trim()) apply('search', value);
		}, 250);
		return () => clearTimeout(timer);
	});

	async function load(id: string, query: AgentFilters, start: number, signal: AbortSignal) {
		loading = true;
		loadError = '';
		try {
			const page = await listAgents(id, { ...query, limit: agentPageSize, offset: start }, signal);
			if (signal.aborted) return;
			rows = page.agents;
			total = page.total_count;
			if (!rows.length && start > 0) offset = Math.max(0, start - agentPageSize);
		} catch (err) {
			if (!signal.aborted) loadError = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			if (!signal.aborted) loading = false;
		}
	}

	$effect(() => {
		void reload;
		const request = new AbortController();
		const id = connection.id;
		const query = { ...current };
		const start = offset;
		untrack(() => void load(id, query, start, request.signal));
		return () => request.abort();
	});

	async function unlink(agent: WazuhAgent) {
		if (disabled) return;
		busy = true;
		error = '';
		try {
			if (
				!(await confirm({
					title: t('wazuh_agents.unlink_title', { name: agent.name || agent.agent_id }),
					message: t('wazuh_agents.unlink_help'),
					confirmLabel: t('wazuh_agents.unlink'),
					danger: true
				}))
			)
				return;
			await changeAgentLink(connection.id, agent);
			reload += 1;
		} catch (err) {
			if (isAgentReviewChanged(err)) changed();
			else error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}
	function changed() {
		selected = undefined;
		error = t('wazuh_agents.outcome_review_changed');
		reload += 1;
	}
</script>

{#snippet name(row: WazuhAgent)}<strong class="truncate" title={row.name || row.agent_id}
		>{row.name || row.agent_id}</strong
	>{#if row.manager}<span class="secondary">{t('wazuh_agents.manager')}</span>{/if}{/snippet}
{#snippet agentId(row: WazuhAgent)}<code>{row.agent_id}</code>{/snippet}
{#snippet status(row: WazuhAgent)}<AgentStatus status={row.status} gone={!!row.gone_at} />{/snippet}
{#snippet version(row: WazuhAgent)}{row.version || '—'}{#if row.outdated}<span class="secondary"
			>{t('wazuh_agents.older')}</span
		>{/if}{/snippet}
{#snippet os(row: WazuhAgent)}{[row.os.name || row.os.platform, row.os.version].filter(Boolean).join(' ') ||
		'—'}{/snippet}
{#snippet groups(row: WazuhAgent)}
	<span class="truncate" title={row.groups.join(', ')}>
		{row.groups.slice(0, 2).join(', ') || '—'}{#if row.groups.length > 2}
			{tn('customfields.tags_more_values', 'customfields.tags_more_values', row.groups.length - 2)}{/if}
	</span>
{/snippet}
{#snippet contact(row: WazuhAgent)}<Time
		value={row.last_keepalive_at || null}
		relativeLocale={i18n.lang}
		seconds
	/>{/snippet}
{#snippet device(row: WazuhAgent)}
	{#if row.device_id && can('device.view')}<a
			href={link(`/devices?open=${encodeURIComponent(row.device_id)}`)}>{row.device_name || row.device_id}</a
		>
	{:else}{row.device_name || row.device_id || '—'}{/if}
{/snippet}
{#snippet actions(row: WazuhAgent)}
	{@const agentName = row.name || row.agent_id}
	{#if row.device_id}
		{@const label = t('wazuh_agents.unlink')}
		<Button
			size="sm"
			{disabled}
			aria-label={t('wazuh_agents.unlink_named', { agent: agentName })}
			onclick={() => void unlink(row)}>{label}</Button
		>
	{:else if !row.manager && !row.gone_at && canListScopedDevices(connection, can)}
		{@const label = t('wazuh_agents.link_device')}
		<Button
			size="sm"
			{disabled}
			aria-label={t('wazuh_agents.link_named', { agent: agentName })}
			onclick={() => (selected = row)}>{label}</Button
		>
	{/if}
{/snippet}

<div class="filters">
	<SearchField label={t('wazuh_agents.search_agents')} bind:value={search} maxlength={200} />
	<Field label={t('wazuh_agents.state')}>
		{#snippet children(f)}<Select
				{...f}
				value={current.status ?? ''}
				onchange={(e) => apply('status', e.currentTarget.value)}
				options={[all, ...agentStates.map((value) => ({ value, label: t(`wazuh_agents.state_${value}`) }))]}
			/>{/snippet}
	</Field>
	<Field label={t('wazuh_agents.linked_device')}>
		{#snippet children(f)}<Select
				{...f}
				value={current.linked ?? ''}
				onchange={(e) => apply('linked', e.currentTarget.value)}
				options={[
					all,
					{ value: 'yes', label: t('wazuh_agents.linked') },
					{ value: 'no', label: t('wazuh_agents.coverage_unlinked') }
				]}
			/>{/snippet}
	</Field>
	<Field label={t('wazuh.version')}>
		{#snippet children(f)}<Select
				{...f}
				value={current.outdated ?? ''}
				onchange={(e) => apply('outdated', e.currentTarget.value)}
				options={[
					all,
					{ value: 'yes', label: t('wazuh_agents.older') },
					{ value: 'no', label: t('wazuh_agents.not_older') }
				]}
			/>{/snippet}
	</Field>
	<Field label={t('wazuh_agents.presence')}>
		{#snippet children(f)}<Select
				{...f}
				value={current.gone ?? ''}
				onchange={(e) => apply('gone', e.currentTarget.value)}
				options={[
					{ value: '', label: t('wazuh_agents.present') },
					{ value: 'yes', label: t('wazuh_agents.state_gone') },
					{ value: 'all', label: t('wazuh_agents.all') }
				]}
			/>{/snippet}
	</Field>
</div>
{#if error}<Notice tone="danger" message={error} />{/if}
<Table
	{rows}
	{columns}
	key={(row) => row.agent_id}
	label={t('wazuh_agents.agents')}
	{loading}
	error={loadError || null}
	onretry={() => (reload += 1)}
	emptyText={t('wazuh_agents.agents_empty')}
/>
<AgentPager
	{offset}
	count={rows.length}
	{total}
	disabled={loading || busy}
	onpage={(direction) => (offset += direction * agentPageSize)}
/>
{#if selected}
	<AgentLinkSheet
		{connection}
		agent={selected}
		onchanged={changed}
		onclose={() => (selected = undefined)}
		onlinked={() => {
			selected = undefined;
			reload += 1;
		}}
	/>
{/if}

<style>
	.truncate {
		display: block;
		max-inline-size: 15rem;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.filters {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(10rem, 100%), 1fr));
		align-items: end;
		gap: var(--space-2);
	}
	.filters > :global(.form-group) {
		margin-block-end: 0;
	}
	.secondary {
		display: block;
		color: var(--text-muted);
		font-size: var(--text-sm);
	}
</style>
