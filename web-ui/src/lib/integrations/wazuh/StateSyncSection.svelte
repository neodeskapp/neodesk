<script lang="ts">
	import { updateConnection, type ConnectionDetail } from '#lib/api/wazuh.ts';
	import { stateKinds, type StateKind } from '#lib/api/wazuh-state.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import FormSection from '#lib/ui/FormSection.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Switch from '#lib/ui/Switch.svelte';
	import Time from '#lib/ui/Time.svelte';

	let {
		connection,
		onchange,
		onrefresh
	}: {
		connection: ConnectionDetail;
		onchange: () => Promise<void>;
		onrefresh: () => Promise<void>;
	} = $props();

	let changes = $state<Partial<Record<StateKind, boolean>>>({});
	let busy = $state(false);
	let error = $state('');
	const disabled = $derived(
		!canWrite('server.config') || connection.orphaned || connection.setup_running || busy
	);

	function change(kind: StateKind, value: boolean) {
		const next = { ...changes, [kind]: value };
		if (value === connection.sync[kind]) next[kind] = undefined;
		changes = next;
	}

	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (disabled) return;
		busy = true;
		error = '';
		try {
			await updateConnection(connection.id, {
				sync: Object.fromEntries(Object.entries(changes).filter(([, value]) => value !== undefined))
			});
			await onchange();
			changes = {};
		} catch (err) {
			error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}
</script>

<FormSection title={t('wazuh_state.sync_title')} id="wazuh-device-state">
	<form onsubmit={save}>
		{#each stateKinds as kind (kind)}
			{@const state = connection.state_sync?.[kind]}
			<div class="sync-kind">
				<Switch
					label={t(kind === 'sca' ? 'wazuh_state.sync_sca' : `wazuh_state.${kind}`)}
					checked={changes[kind] ?? connection.sync[kind]}
					{disabled}
					onchange={(e) => change(kind, e.currentTarget.checked)}
				/>
				{#if state}
					{#if state.state === 'sync_disabled'}
						<!-- Off here says so itself; saved as on, the connection or its agent sync is off -->
						{#if connection.sync[kind]}<p>{t('wazuh_state.sync_needs_agents')}</p>{/if}
					{:else if state.state !== 'available' && state.state !== 'error'}
						<p>{t(`wazuh_state.status_${state.state}`)}</p>
					{/if}
					{#if state.state === 'available' || state.state === 'awaiting_sync' || state.state === 'error' || state.state === 'index_missing'}
						<dl>
							<div>
								<dt>{t('wazuh_state.last_round')}</dt>
								<dd><Time value={state.last_complete_round_at} empty={t('wazuh_agents.sync_never')} /></dd>
							</div>
							<div>
								<dt>{t('wazuh_state.with_state')}</dt>
								<dd>{formatNumber(state.state_agent_count)}</dd>
							</div>
							<div>
								<dt>{t('wazuh_state.waiting_agents')}</dt>
								<dd>{formatNumber(state.waiting_agent_count)}</dd>
							</div>
						</dl>
					{/if}
					{#if state.page_agent_count !== undefined}
						<p>{t('wazuh_state.page_reduced', { count: formatNumber(state.page_agent_count) })}</p>
					{/if}
					{#if state.last_error}
						<dl>
							<div>
								<dt>{t('wazuh_state.last_error')}</dt>
								<dd><Time value={state.last_error_at} /></dd>
							</div>
						</dl>
						<p class="last-error" title={state.last_error}>{state.last_error}</p>
					{/if}
				{/if}
			</div>
		{/each}
		<div class="buttons">
			{#if Object.values(changes).some((value) => value !== undefined)}
				<Button type="submit" variant="primary" {disabled} {busy}>{t('actions.save')}</Button>
			{/if}
			<Button onclick={onrefresh} disabled={busy}>{t('actions.refresh')}</Button>
		</div>
	</form>
	{#if error}<Notice tone="danger" message={error} />{/if}
</FormSection>

<style>
	form,
	.sync-kind {
		display: grid;
		gap: var(--space-2);
		overflow-wrap: anywhere;
		min-width: 0;
	}
	.sync-kind + .sync-kind {
		border-block-start: 1px solid var(--border);
		padding-block-start: var(--space-2);
	}
	.buttons,
	dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
	}
	dl,
	dd,
	p {
		margin: 0;
	}
	dt,
	p {
		color: var(--text-secondary);
	}
</style>
