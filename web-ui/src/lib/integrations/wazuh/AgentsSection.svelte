<script lang="ts">
	import { untrack } from 'svelte';
	import {
		agentFieldsKept,
		getAgentCoverage,
		getKeptFields,
		setKeptFields,
		syncAgents,
		updateConnection,
		type AgentCoverage,
		type Connection
	} from '#lib/api/wazuh.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can, canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Field from '#lib/ui/Field.svelte';
	import FormSection from '#lib/ui/FormSection.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Switch from '#lib/ui/Switch.svelte';
	import { confirm } from '#lib/ui/dialogs.svelte.ts';
	import { agentsHref, agentSyncOn, coverageHref, coverageItems, type CoverageItem } from './agents.ts';
	import { canListScopedDevices } from './scoped-devices.ts';
	import Time from '#lib/ui/Time.svelte';

	let { connection, onchange }: { connection: Connection; onchange: () => void } = $props();
	let saved = $state.raw(untrack(() => connection));
	let enabled = $state(untrack(() => connection.sync.agents));
	let group = $state(untrack(() => connection.agent_group));
	let coverage = $state.raw<AgentCoverage>();
	let kept = $state<boolean>();
	let busy = $state(false);
	let settingsError = $state('');
	let coverageError = $state('');
	let fieldsError = $state('');
	const dirty = $derived(enabled !== saved.sync.agents || group.trim() !== saved.agent_group);
	const disabled = $derived(!canWrite('server.config') || saved.orphaned || connection.setup_running || busy);
	const metrics: CoverageItem[] = [
		'without_agent',
		'unlinked',
		'disconnected',
		'outdated',
		'never_connected'
	];
	const counts = $derived(coverage && coverageItems(coverage));
	const messageOf = (error: unknown) => (error instanceof Error ? error.message : t('errors.server_error'));

	async function load(id: string, signal?: AbortSignal) {
		coverageError = '';
		fieldsError = '';
		await Promise.all([
			getAgentCoverage(id, signal).then(
				(value) => {
					if (!signal?.aborted) coverage = value;
				},
				(error) => {
					if (!signal?.aborted) coverageError = messageOf(error);
				}
			),
			getKeptFields(id, signal).then(
				(value) => {
					if (!signal?.aborted) kept = agentFieldsKept(value);
				},
				(error) => {
					if (!signal?.aborted) fieldsError = messageOf(error);
				}
			)
		]);
	}

	$effect(() => {
		const request = new AbortController();
		const id = connection.id;
		untrack(() => void load(id, request.signal));
		return () => request.abort();
	});

	async function run(action: () => Promise<void>) {
		if (disabled) return;
		busy = true;
		settingsError = '';
		try {
			await action();
		} catch (error) {
			settingsError = messageOf(error);
		} finally {
			busy = false;
		}
	}

	function save() {
		return run(async () => {
			const groupChanged = group.trim() !== saved.agent_group;
			const resetsAgentData = groupChanged && (await getAgentCoverage(saved.id)).has_agent_data;
			if (
				resetsAgentData &&
				!(await confirm({
					title: t('wazuh_agents.group_change_title'),
					message: t('wazuh_agents.reset_agents_help'),
					confirmLabel: t('actions.save'),
					danger: true
				}))
			)
				return;
			if (
				!resetsAgentData &&
				kept &&
				saved.sync.agents &&
				!enabled &&
				!(await confirm({
					title: t('wazuh_agents.pause_title'),
					message: t('wazuh_agents.pause_help'),
					confirmLabel: t('actions.save')
				}))
			)
				return;
			saved = await updateConnection(saved.id, {
				...(enabled !== saved.sync.agents ? { sync: { agents: enabled } } : {}),
				...(group.trim() !== saved.agent_group ? { agent_group: group.trim() } : {})
			});
			enabled = saved.sync.agents;
			group = saved.agent_group;
			onchange();
			await load(saved.id);
		});
	}

	function changeFields() {
		return run(async () => {
			if (
				kept &&
				!(await confirm({
					title: t('wazuh_agents.release_title'),
					message: t('wazuh_agents.release_help'),
					confirmLabel: t('wazuh_agents.release'),
					danger: true
				}))
			)
				return;
			try {
				kept = agentFieldsKept(await setKeptFields(saved.id, !kept));
			} catch (error) {
				// Refresh after a refusal in case another administrator changed the fields.
				await load(saved.id);
				throw error;
			}
		});
	}
</script>

<FormSection title={t('wazuh_agents.agents')} id="wazuh-agents">
	<form
		onsubmit={(event) => {
			event.preventDefault();
			void save();
		}}
	>
		<Switch label={t('wazuh_agents.sync')} bind:checked={enabled} {disabled} />
		<Field label={t('wazuh_agents.agent_group')} hint={t('wazuh_agents.agent_group_help')} width="medium">
			{#snippet children(f)}<Input {...f} bind:value={group} {disabled} />{/snippet}
		</Field>
		{#if dirty}<Button variant="primary" type="submit" {disabled}>{t('actions.save')}</Button>{/if}
	</form>
	{#if settingsError}<Notice tone="danger" message={settingsError} />{/if}
	<div class="sync" aria-live="polite">
		{#if coverageError}
			<Notice tone="danger" message={coverageError} />
			<Button size="sm" onclick={() => void load(saved.id)} {disabled}>{t('actions.refresh')}</Button>
		{:else if coverage}
			<p>
				<strong>{t('wazuh_agents.last_sync')}</strong>&nbsp;
				{#if coverage.last_sync_at}
					<Time value={coverage.last_sync_at} seconds /> · {t(
						`wazuh_agents.sync_${coverage.last_sync_error ? 'failed' : coverage.last_sync_complete ? 'complete' : 'partial'}`
					)}
				{:else}{t('wazuh_agents.sync_never')}{/if}
			</p>
			{#if coverage.last_sync_error}<Notice tone="danger" message={coverage.last_sync_error} />{/if}
			{#if coverage.last_sync_notes.length}
				<ul>
					{#each coverage.last_sync_notes as note, index (index)}<li>{note}</li>{/each}
				</ul>
			{/if}
		{/if}
	</div>
	<div class="links">
		<Button
			size="sm"
			disabled={disabled || dirty || !agentSyncOn(saved)}
			onclick={() =>
				void run(async () => {
					await syncAgents(saved.id);
					await load(saved.id);
				})}>{t('wazuh_agents.sync_now')}</Button
		>
		<Button size="sm" href={link(agentsHref(saved.id))}>{t('wazuh_agents.agents')}</Button>
		<Button size="sm" href={link(agentsHref(saved.id, { view: 'suggestions' }))}
			>{t('wazuh_agents.suggestions')}{#if coverage}
				&nbsp;({formatNumber(coverage.suggestions_open_count)}){/if}</Button
		>
	</div>
	{#if counts}
		<ul class="coverage">
			{#each metrics as metric (metric)}
				<li>
					{#if metric !== 'without_agent' || canListScopedDevices(saved, can)}
						<a href={link(coverageHref(saved.id, metric))}
							><strong>{formatNumber(counts[metric])}</strong>&nbsp;{t(`wazuh_agents.coverage_${metric}`)}</a
						>
					{:else}<strong>{formatNumber(counts[metric])}</strong>&nbsp;{t(
							`wazuh_agents.coverage_${metric}`
						)}{/if}
				</li>
			{/each}
		</ul>
	{/if}
	{#if fieldsError}<Notice tone="danger" message={fieldsError} />{/if}
	{#if kept !== undefined}
		<Switch
			label={t('wazuh_agents.keep_fields')}
			hint={t('wazuh_agents.keep_fields_help')}
			checked={kept}
			{disabled}
			onclick={(event) => {
				event.preventDefault();
				void changeFields();
			}}
		/>
	{/if}
</FormSection>

<style>
	form,
	.sync {
		display: grid;
		justify-items: start;
		gap: var(--space-2);
	}
	p,
	ul {
		margin: 0;
	}
	.links {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.coverage {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
		padding: 0;
		list-style: none;
	}
</style>
