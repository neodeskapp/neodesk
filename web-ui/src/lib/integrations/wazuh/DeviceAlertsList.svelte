<!--
  A device's imported alerts from one connection, newest first, 25 to a
  page (GET /api/devices/{id}/wazuh/alerts). Requested when opened and on
  paging, never polled.
-->
<script lang="ts">
	import { listDeviceAlerts, type AlertList } from '#lib/api/wazuh-alerts.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Select from '#lib/ui/Select.svelte';
	import States from '#lib/ui/States.svelte';
	import AlertEntries from './AlertEntries.svelte';
	import { alertPageSize, pageOffset } from './alerts.ts';

	let {
		id,
		connection,
		connections,
		onselect,
		onclose
	}: {
		id: string;
		connection: string;
		connections: { value: string; label: string }[];
		onselect: (connection: string) => void;
		onclose: () => void;
	} = $props();

	const uid = $props.id();
	let heading: HTMLHeadingElement;
	let offset = $state(0);
	let level = $state<number | null>(null);
	let applied = $state<number | undefined>(undefined);
	let retry = $state(0);
	let failed = $state('');
	let page = $state.raw<AlertList>();
	let loading = $state(true);

	$effect(() => heading.focus());
	$effect(() => {
		void retry;
		const request = new AbortController();
		const query = { connection_id: connection, offset, limit: alertPageSize, min_level: applied };
		loading = true;
		failed = '';
		void listDeviceAlerts(id, query, request.signal).then(
			(answer) => {
				if (request.signal.aborted) return;
				page = answer;
				loading = false;
			},
			(error) => {
				if (request.signal.aborted) return;
				page = undefined;
				loading = false;
				failed = error instanceof Error && error.message ? error.message : t('errors.server_error');
			}
		);
		return () => request.abort();
	});

	function apply(event: SubmitEvent) {
		event.preventDefault();
		offset = 0;
		applied =
			typeof level === 'number' && Number.isInteger(level) && level >= 1 && level <= 16 ? level : undefined;
	}
</script>

<section aria-labelledby="{uid}-title" class="alerts-list" aria-busy={loading}>
	<header>
		<h3 id="{uid}-title" bind:this={heading} tabindex="-1">{t('wazuh_alerts.alerts')}</h3>
		<Button size="sm" onclick={onclose}>{t('wazuh_state.back')}</Button>
	</header>
	{#if connections.length > 1}
		<Field label={t('wazuh_agents.connection')}>
			{#snippet children(f)}
				<Select
					{...f}
					value={connection}
					options={connections}
					onchange={(e) => {
						offset = 0;
						onselect(e.currentTarget.value);
					}}
				/>
			{/snippet}
		</Field>
	{/if}
	<form onsubmit={apply}>
		<Field label={t('wazuh_alerts.min_level')} width="short">
			{#snippet children(f)}<Input
					{...f}
					type="number"
					min={1}
					max={16}
					step={1}
					bind:value={level}
				/>{/snippet}
		</Field>
		<Button size="sm" type="submit">{t('wazuh_state.apply_filters')}</Button>
	</form>
	<!-- The last page stays while the next one loads: replacing it would
	     take the paging buttons, and the keyboard focus on them, away -->
	{#if failed}
		<States kind="error" message={failed} onretry={() => retry++} />
	{:else if !page}
		<States kind="loading" />
	{:else}
		{#if !page.alerts.length}
			<States message={t('wazuh_alerts.no_rows')} />
		{:else}
			<AlertEntries alerts={page.alerts} />
		{/if}
		{#if page.offset > 0 || page.offset + page.limit < page.total_count}
			<nav aria-label={t('wazuh_agents.pagination')}>
				<Button
					size="sm"
					disabled={loading || page.offset === 0}
					onclick={() => page && (offset = pageOffset(page, -1))}>{t('wazuh_agents.previous')}</Button
				>
				<span aria-live="polite">{t('wazuh_state.row_count', { count: formatNumber(page.total_count) })}</span
				>
				<Button
					size="sm"
					disabled={loading || page.offset + page.limit >= page.total_count}
					onclick={() => page && (offset = pageOffset(page, 1))}>{t('wazuh_agents.next')}</Button
				>
			</nav>
		{/if}
	{/if}
</section>

<style>
	.alerts-list {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	header,
	form,
	nav {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2) var(--space-4);
	}
	header {
		justify-content: space-between;
	}
	form {
		align-items: end;
	}
	form > :global(.form-group) {
		margin: 0;
	}
	h3 {
		margin: 0;
	}
</style>
