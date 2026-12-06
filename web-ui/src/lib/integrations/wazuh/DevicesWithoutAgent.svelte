<script lang="ts">
	import { untrack } from 'svelte';
	import type { Device } from '#lib/api/devices.ts';
	import type { Connection } from '#lib/api/wazuh.ts';
	import { deviceName } from '#lib/devices/model.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import Table from '#lib/ui/Table.svelte';
	import type { Column } from '#lib/ui/table.ts';
	import AgentPager from './AgentPager.svelte';
	import { agentPageSize } from './agents.ts';
	import { linkedDeviceIds, listScopedDevices } from './scoped-devices.ts';

	let { connection }: { connection: Connection } = $props();
	let devices = $state.raw<Device[]>();
	let error = $state('');
	let offset = $state(0);
	let reload = $state(0);
	const rows = $derived(devices?.slice(offset, offset + agentPageSize) ?? []);
	const columns = $derived<Column<Device>[]>([
		{ id: 'name', label: t('wazuh_agents.device'), cell: name, primary: true }
	]);

	async function load(conn: Connection, signal: AbortSignal) {
		error = '';
		try {
			const [rows, linked] = await Promise.all([
				listScopedDevices(conn, signal),
				linkedDeviceIds(conn.id, signal)
			]);
			if (signal.aborted) return;
			devices = rows.filter((row) => !linked.has(row.id));
		} catch (err) {
			if (!signal.aborted) error = err instanceof Error ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		void reload;
		const conn = connection;
		const request = new AbortController();
		untrack(() => void load(conn, request.signal));
		return () => request.abort();
	});
</script>

{#snippet name(row: Device)}
	<a href={link(`/devices?open=${encodeURIComponent(row.id)}`)}>{deviceName(row) || row.id}</a>
	{#if deviceName(row)}
		<code>{row.id}</code>{/if}
{/snippet}

<Table
	{rows}
	{columns}
	key={(row) => row.id}
	label={t('wazuh_agents.coverage_without_agent')}
	loading={!devices && !error}
	error={error || null}
	onretry={() => (reload += 1)}
	emptyText={t('wazuh_agents.devices_empty')}
/>
<AgentPager
	{offset}
	count={rows.length}
	total={devices?.length ?? 0}
	onpage={(direction) => (offset += direction * agentPageSize)}
/>
