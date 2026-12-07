<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { decideSuggestions, listSuggestions, type Connection, type Suggestion } from '#lib/api/wazuh.ts';
	import { t, tn } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can, canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Table from '#lib/ui/Table.svelte';
	import type { Column } from '#lib/ui/table.ts';
	import AgentPager from './AgentPager.svelte';
	import {
		agentPageSize,
		applySuggestionOutcomes,
		conflictingSuggestions,
		pairKey,
		suggestionReasons
	} from './agents.ts';

	let { connection, device }: { connection: Connection; device: string } = $props();
	let rows = $state.raw<Suggestion[]>([]);
	let selection = $state.raw(new Set<string>());
	let failures = $state.raw<Record<string, string>>({});
	let reviewed = $state.raw<Suggestion[]>([]);
	let checkSelection = $state(false);
	const removedFailures = $derived(
		reviewed.filter(
			(row) => failures[pairKey(row)] && !rows.some((current) => pairKey(current) === pairKey(row))
		)
	);
	let total = $state(0);
	let offset = $state(0);
	let loading = $state(true);
	let busy = $state(false);
	let loadError = $state('');
	let actionError = $state('');
	let feedback = $state('');
	let version = $state(0);
	let tableRegion = $state<HTMLElement>();
	const canManage = $derived(canWrite('server.config'));
	const disabled = $derived(!canManage || connection.orphaned || connection.setup_running || busy || loading);
	const selected = $derived(rows.filter((row) => selection.has(pairKey(row))));
	const conflicts = $derived(checkSelection ? conflictingSuggestions(selected) : new Set<string>());
	const columns = $derived<Column<Suggestion>[]>([
		{ id: 'agent', label: t('wazuh_agents.agent'), cell: agent, primary: true },
		{ id: 'device', label: t('wazuh_agents.device'), cell: deviceCell, minWidth: '8rem' },
		{ id: 'reason', label: t('wazuh_agents.reason'), cell: reason },
		{
			id: 'actions',
			visible: canManage,
			label: t('device_detail.tab_actions'),
			labelHidden: true,
			cell: actions,
			align: 'actions'
		}
	]);

	async function load(id: string, deviceId: string, start: number, signal?: AbortSignal) {
		loading = true;
		loadError = '';
		try {
			const page = await listSuggestions(id, start, agentPageSize, deviceId, signal);
			if (signal?.aborted) return;
			rows = page.suggestions;
			total = page.total_count;
			selection = new Set(rows.filter((row) => selection.has(pairKey(row))).map(pairKey));
			if (!rows.length && start > 0)
				offset = Math.max(0, Math.floor((total - 1) / agentPageSize) * agentPageSize);
		} catch (error) {
			if (!signal?.aborted) loadError = error instanceof Error ? error.message : t('errors.server_error');
		} finally {
			if (!signal?.aborted) loading = false;
		}
	}

	$effect(() => {
		void version;
		const request = new AbortController();
		const id = connection.id;
		const selectedDevice = device;
		const start = offset;
		untrack(() => {
			selection = new Set();
			checkSelection = false;
			void load(id, selectedDevice, start, request.signal);
		});
		return () => request.abort();
	});

	async function decide(action: 'confirm' | 'reject', items: Suggestion[]) {
		if (disabled || !items.length) return;
		checkSelection = action === 'confirm' && items.length > 1;
		if (checkSelection && conflictingSuggestions(items).size) return;
		const focused = document.activeElement;
		busy = true;
		actionError = '';
		feedback = '';
		try {
			const pairs = items.map(({ agent_id, device_id, agent_version, suggestion_version }) => ({
				agent_id,
				device_id,
				agent_version,
				suggestion_version
			}));
			const { outcomes } = await decideSuggestions(connection.id, action, pairs);
			const result = applySuggestionOutcomes(rows, pairs, outcomes);
			const decided = new Set(pairs.map(pairKey));
			const nextFailures = Object.fromEntries(Object.entries(failures).filter(([key]) => !decided.has(key)));
			failures = { ...nextFailures, ...result.failures };
			reviewed = [...reviewed.filter((row) => !decided.has(pairKey(row))), ...items];
			rows = result.rows;
			selection = new Set();
			if (result.completed)
				feedback = tn(`wazuh_agents.batch_${action}_one`, `wazuh_agents.batch_${action}`, result.completed);
		} catch (error) {
			actionError = error instanceof Error ? error.message : t('errors.server_error');
		} finally {
			await load(connection.id, device, offset);
			busy = false;
			await tick();
			if (document.activeElement === document.body || document.activeElement?.matches(':disabled')) {
				if (focused instanceof HTMLElement && focused.isConnected && !focused.matches(':disabled'))
					focused.focus();
				else tableRegion?.focus();
			}
		}
	}

	function outcomeMessage(outcome: string): string {
		return t(
			`wazuh_agents.outcome_${['conflict', 'not_found', 'not_visible', 'gone', 'review_changed', 'manager'].includes(outcome) ? outcome : 'error'}`
		);
	}
</script>

{#snippet agent(row: Suggestion)}
	<strong class="name" title={row.agent_name || row.agent_id}>{row.agent_name || row.agent_id}</strong><span
		class="secondary">{row.agent_id}</span
	>
{/snippet}
{#snippet deviceCell(row: Suggestion)}
	{@const name = row.device_name || row.device_id}
	{#if can('device.view')}
		<a class="name" title={name} href={link(`/devices?open=${encodeURIComponent(row.device_id)}`)}>{name}</a>
	{:else}
		<span class="name" title={name}>{name}</span>
	{/if}
	{#if row.device_name}<span class="secondary">{row.device_id}</span>{/if}
{/snippet}
{#snippet reason(row: Suggestion)}
	{#each suggestionReasons(row.reasons) as item (item)}
		<div>{t(`wazuh_agents.reason_${item}`)}</div>
	{/each}
	{#if row.candidate_count > 1}<span class="secondary">{t('wazuh_agents.other_candidates')}</span>{/if}
	{#if conflicts.has(pairKey(row))}<span class="failure">{t('wazuh_agents.selection_conflict_row')}</span
		>{/if}
	{#if failures[pairKey(row)]}<span class="failure" role="status"
			>{outcomeMessage(failures[pairKey(row)] ?? '')}</span
		>{/if}
{/snippet}
{#snippet actions(row: Suggestion)}
	<div class="buttons">
		<Button
			size="sm"
			{disabled}
			aria-label={t('wazuh_agents.confirm_named', {
				agent: row.agent_name || row.agent_id,
				device: row.device_name || row.device_id
			})}
			onclick={() => void decide('confirm', [row])}>{t('wazuh_agents.confirm')}</Button
		>
		<Button
			size="sm"
			{disabled}
			aria-label={t('wazuh_agents.reject_named', {
				agent: row.agent_name || row.agent_id,
				device: row.device_name || row.device_id
			})}
			onclick={() => void decide('reject', [row])}>{t('wazuh_agents.reject')}</Button
		>
	</div>
{/snippet}

<div class="buttons">
	{#if canManage}
		<Button
			size="sm"
			variant="primary"
			disabled={disabled || !selected.length}
			onclick={() => void decide('confirm', selected)}>{t('wazuh_agents.confirm_selected')}</Button
		>
		<Button size="sm" disabled={disabled || !selected.length} onclick={() => void decide('reject', selected)}
			>{t('wazuh_agents.reject_selected')}</Button
		>
	{/if}
	<Button
		size="sm"
		disabled={loading || busy}
		onclick={() => {
			feedback = '';
			actionError = '';
			failures = {};
			reviewed = [];
			version += 1;
		}}>{t('actions.refresh')}</Button
	>
</div>
<div aria-live="polite">
	{#if feedback}<p>{feedback}</p>{/if}
	{#each removedFailures as row (pairKey(row))}
		<p class="failure">
			<span class="pair">
				<span>{t('wazuh_agents.agent')}: {row.agent_name || row.agent_id}</span>
				<span>{t('wazuh_agents.device')}: {row.device_name || row.device_id}</span>
			</span>
			<span>{outcomeMessage(failures[pairKey(row)] ?? '')}</span>
		</p>
	{/each}
</div>
{#if conflicts.size}<Notice tone="warning" message={t('wazuh_agents.selection_conflict')} />{/if}
{#if actionError}<Notice tone="danger" message={actionError} />{/if}
<div role="region" aria-label={t('wazuh_agents.suggestions')} tabindex="-1" bind:this={tableRegion}>
	<Table
		{rows}
		{columns}
		key={pairKey}
		label={t('wazuh_agents.suggestions')}
		{loading}
		error={loadError || null}
		onretry={() => (version += 1)}
		emptyText={t('wazuh_agents.suggestions_empty')}
		selectable={canManage}
		bind:selection
		selectAllLabel={t('wazuh_agents.select_page')}
		selectLabel={(row) =>
			t('wazuh_agents.select_pair', {
				agent: row.agent_name || row.agent_id,
				device: row.device_name || row.device_id
			})}
	/>
</div>
<AgentPager
	{offset}
	count={rows.length}
	{total}
	disabled={busy || loading}
	onpage={(direction) => {
		actionError = '';
		feedback = '';
		failures = {};
		reviewed = [];
		offset = Math.max(0, offset + (direction === 1 ? rows.length : -agentPageSize));
	}}
/>

<style>
	.name {
		display: block;
		max-inline-size: 15rem;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.buttons {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.secondary,
	.failure {
		display: block;
		font-size: var(--text-sm);
	}
	.secondary {
		color: var(--text-muted);
	}
	.failure {
		color: var(--danger);
		white-space: normal;
	}
	/* The pair and what happened to it, as parts of the layout */
	p.failure {
		display: grid;
		gap: var(--space-1);
	}
	.pair {
		display: flex;
		flex-wrap: wrap;
		gap: 0 var(--space-3);
		overflow-wrap: anywhere;
	}
</style>
