<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { decideSuggestions, listSuggestions, type Connection, type Suggestion } from '#lib/api/wazuh.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can, canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Table from '#lib/ui/Table.svelte';
	import type { Column } from '#lib/ui/table.ts';
	import AgentPager from './AgentPager.svelte';
	import { agentPageSize, applySuggestionOutcomes, pairKey, suggestionReason } from './agents.ts';

	let { connection, device }: { connection: Connection; device: string } = $props();
	let rows = $state.raw<Suggestion[]>([]);
	let selection = $state.raw(new Set<string>());
	let failures = $state.raw<Record<string, string>>({});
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
	const columns = $derived<Column<Suggestion>[]>([
		{ id: 'agent', label: t('wazuh_agents.agent'), cell: agent, primary: true },
		{ id: 'device', label: t('wazuh_agents.device'), cell: deviceCell },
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

	async function load(id: string, deviceId: string, start: number, signal: AbortSignal) {
		loading = true;
		loadError = '';
		selection = new Set();
		failures = {};
		try {
			if (deviceId) {
				// The suggestions route pages by strength and has no device filter.
				const matches: Suggestion[] = [];
				for (let cursor = 0; ;) {
					const batch = await listSuggestions(id, cursor, 500, signal);
					matches.push(...batch.suggestions.filter((row) => row.device_id === deviceId));
					cursor += batch.suggestions.length;
					if (cursor >= batch.total_count || !batch.suggestions.length) break;
				}
				if (signal.aborted) return;
				rows = matches.slice(start, start + agentPageSize);
				total = matches.length;
			} else {
				const page = await listSuggestions(id, start, agentPageSize, signal);
				if (signal.aborted) return;
				rows = page.suggestions;
				total = page.total_count;
			}
			if (!rows.length && start > 0) offset = Math.max(0, start - agentPageSize);
		} catch (error) {
			if (!signal.aborted) loadError = error instanceof Error ? error.message : t('errors.server_error');
		} finally {
			if (!signal.aborted) loading = false;
		}
	}

	$effect(() => {
		void version;
		const request = new AbortController();
		const id = connection.id;
		const selectedDevice = device;
		const start = offset;
		untrack(() => void load(id, selectedDevice, start, request.signal));
		return () => request.abort();
	});

	async function decide(action: 'confirm' | 'reject', items: Suggestion[]) {
		if (disabled || !items.length) return;
		const focused = document.activeElement;
		busy = true;
		actionError = '';
		feedback = '';
		try {
			const pairs = items.map(({ agent_id, device_id }) => ({ agent_id, device_id }));
			const { outcomes } = await decideSuggestions(connection.id, action, pairs);
			const result = applySuggestionOutcomes(rows, pairs, outcomes);
			const decided = new Set(pairs.map(pairKey));
			const nextFailures = Object.fromEntries(Object.entries(failures).filter(([key]) => !decided.has(key)));
			failures = { ...nextFailures, ...result.failures };
			rows = result.rows;
			selection = new Set(rows.filter((row) => selection.has(pairKey(row))).map(pairKey));
			total = Math.max(rows.length + offset, total - result.completed);
			if (result.completed)
				feedback = t(`wazuh_agents.batch_${action}`, { count: formatNumber(result.completed) });
			if (!rows.length) version += 1;
		} catch (error) {
			actionError = error instanceof Error ? error.message : t('errors.server_error');
		} finally {
			busy = false;
			await tick();
			if (!focused?.isConnected && document.activeElement === document.body) tableRegion?.focus();
		}
	}

	function outcomeMessage(outcome: string): string {
		return t(
			`wazuh_agents.outcome_${['conflict', 'not_found', 'not_visible', 'gone'].includes(outcome) ? outcome : 'error'}`
		);
	}
</script>

{#snippet agent(row: Suggestion)}
	<strong>{row.agent_name || row.agent_id}</strong><span class="secondary">{row.agent_id}</span>
{/snippet}
{#snippet deviceCell(row: Suggestion)}
	{#if can('device.view')}<a href={link(`/devices?open=${encodeURIComponent(row.device_id)}`)}
			>{row.device_name || row.device_id}</a
		>
	{:else}{row.device_name || row.device_id}{/if}
	{#if row.device_name}<span class="secondary">{row.device_id}</span>{/if}
{/snippet}
{#snippet reason(row: Suggestion)}
	{t(`wazuh_agents.reason_${suggestionReason(row.reasons)}`)}
	{#if row.candidate_count > 1}<span class="secondary">{t('wazuh_agents.other_candidates')}</span>{/if}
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
			version += 1;
		}}>{t('actions.refresh')}</Button
	>
</div>
<div aria-live="polite">
	{#if feedback}<p>{feedback}</p>{/if}
</div>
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
		offset = Math.max(0, offset + (direction === 1 ? rows.length : -agentPageSize));
	}}
/>

<style>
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
</style>
