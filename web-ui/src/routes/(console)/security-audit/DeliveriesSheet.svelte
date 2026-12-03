<!--
  A SIEM target's delivery log: its last 50 messages, newest first, with
  time, event, result, attempts and what went wrong
  (GET /api/integrations/targets/{id}/deliveries?limit=50). A wide details
  sheet with Refresh and Close; opened from the target's row menu.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import { listDeliveries, type Delivery, type SyslogTarget } from '#lib/api/forwarding.ts';
	import { formatDateTime } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { DELIVERY_TONE, eventLabel } from '#lib/people/forwarding.ts';
	import Button from '#lib/ui/Button.svelte';
	import Empty from '#lib/ui/Empty.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import States from '#lib/ui/States.svelte';
	import Status from '#lib/ui/Status.svelte';
	import Table from '#lib/ui/Table.svelte';
	import type { Column } from '#lib/ui/table.ts';
	import { ICONS } from '#lib/util/display.ts';

	let { target, onclose }: { target: SyslogTarget; onclose: () => void } = $props();

	let open = $state(true);
	let rows = $state.raw<Delivery[] | null>(null);
	let failed = $state<string | null>(null);
	let loading = $state(false);

	async function load() {
		loading = true;
		failed = null;
		try {
			rows = await listDeliveries(target.id, 50);
		} catch (err) {
			failed = err instanceof Error && err.message ? err.message : t('auditforward.request_failed');
		} finally {
			loading = false;
		}
	}
	$effect(() => {
		untrack(() => void load());
	});

	const statusLabel = (s: string) => {
		const key = `auditforward.status_${s}`;
		const said = t(key);
		return said && said !== key ? said : s;
	};

	const columns = $derived<Column<Delivery>[]>([
		{ id: 'time', label: t('auditforward.col_time'), cell: timeCell, class: 'col-time' },
		{ id: 'event', label: t('auditforward.col_event'), cell: eventCell },
		{ id: 'status', label: t('auditforward.col_result'), cell: statusCell },
		{ id: 'attempts', label: t('auditforward.col_attempts'), cell: attemptsCell, align: 'num' },
		{ id: 'error', label: t('auditforward.col_error'), cell: errorCell, class: 'col-error' }
	]);
</script>

{#snippet timeCell(d: Delivery)}{#if d.created_at}<time datetime={new Date(d.created_at).toISOString()}
			>{formatDateTime(d.created_at, { seconds: true })}</time
		>{:else}<Empty />{/if}{/snippet}
{#snippet eventCell(d: Delivery)}{eventLabel(d.event_type, t)}{/snippet}
{#snippet statusCell(d: Delivery)}<Status
		tone={DELIVERY_TONE[d.status] ?? 'neutral'}
		label={statusLabel(d.status)}
	/>{/snippet}
{#snippet attemptsCell(d: Delivery)}{d.attempts}{/snippet}
{#snippet errorCell(d: Delivery)}{#if d.last_error}{d.last_error}{:else}<Empty />{/if}{/snippet}

<Sheet
	bind:open
	wide
	title={t('auditforward.deliveries_title', { name: target.name })}
	subtitle={t('auditforward.deliveries_desc', { address: target.url })}
	{onclose}
>
	<div class="log">
		{#if failed !== null}
			<States
				kind="error"
				message={`${t('auditforward.deliveries_failed')} ${failed}`}
				onretry={() => void load()}
			/>
		{:else if rows === null}
			<States kind="loading" />
		{:else if !rows.length}
			<States message={t('auditforward.deliveries_empty')} />
		{:else}
			<Table
				{rows}
				{columns}
				key={(d) => d.id}
				label={t('auditforward.deliveries_title', { name: target.name })}
			/>
		{/if}
	</div>
	{#snippet footer()}
		<Button icon={ICONS.refresh} busy={loading} onclick={() => void load()}>{t('actions.refresh')}</Button>
		<Button
			onclick={() => {
				open = false;
				onclose();
			}}>{t('actions.close')}</Button
		>
	{/snippet}
</Sheet>

<style>
	.log :global(td.col-time) {
		white-space: nowrap;
	}
	.log :global(td.col-error) {
		overflow-wrap: anywhere;
	}
</style>
