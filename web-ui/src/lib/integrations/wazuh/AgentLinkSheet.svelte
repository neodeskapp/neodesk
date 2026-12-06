<script lang="ts">
	import { untrack } from 'svelte';
	import { type Device } from '#lib/api/devices.ts';
	import { changeAgentLink, isAgentReviewChanged, type Connection, type WazuhAgent } from '#lib/api/wazuh.ts';
	import { deviceName } from '#lib/devices/model.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Field from '#lib/ui/Field.svelte';
	import SearchField from '#lib/ui/SearchField.svelte';
	import Select from '#lib/ui/Select.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import States from '#lib/ui/States.svelte';
	import { listScopedDevices } from './scoped-devices.ts';

	let {
		connection,
		agent,
		onclose,
		onlinked,
		onchanged
	}: {
		connection: Connection;
		agent: WazuhAgent;
		onclose: () => void;
		onlinked: () => void;
		onchanged: () => void;
	} = $props();
	let devices = $state.raw<Device[]>();
	let selected = $state('');
	let search = $state('');
	let loadError = $state('');
	let error = $state('');
	let busy = $state(false);
	let reload = $state(0);
	const options = $derived(
		(devices ?? [])
			.filter((device) =>
				`${deviceName(device)} ${device.id}`.toLowerCase().includes(search.trim().toLowerCase())
			)
			.map((device) => ({ value: device.id, label: `${deviceName(device)} (${device.id})` }))
	);

	$effect(() => {
		void reload;
		const request = new AbortController();
		const current = connection;
		untrack(() => {
			loadError = '';
			void listScopedDevices(current, request.signal).then(
				(value) => {
					if (!request.signal.aborted) devices = value;
				},
				(err) => {
					if (!request.signal.aborted)
						loadError = err instanceof Error ? err.message : t('errors.server_error');
				}
			);
		});
		return () => request.abort();
	});

	async function save() {
		if (busy || !selected || !options.some((option) => option.value === selected)) return;
		busy = true;
		error = '';
		try {
			await changeAgentLink(connection.id, agent, selected);
			onlinked();
		} catch (err) {
			if (isAgentReviewChanged(err)) {
				onchanged();
				return;
			}
			error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}
</script>

<Sheet
	title={t('wazuh_agents.link_device')}
	subtitle={agent.name || agent.agent_id}
	onclose={() => {
		if (!busy) onclose();
	}}
>
	{#if loadError}<States kind="error" message={loadError} onretry={() => (reload += 1)} />
	{:else if !devices}<States kind="loading" />
	{:else}
		<form
			id="wazuh-link-device"
			onsubmit={(event) => {
				event.preventDefault();
				void save();
			}}
		>
			<SearchField
				label={t('wazuh_agents.search_devices')}
				bind:value={search}
				oninput={() => (selected = '')}
				disabled={busy}
			/>
			<Field label={t('wazuh_agents.device')}>
				{#snippet children(f)}<Select
						{...f}
						bind:value={selected}
						disabled={busy}
						options={[{ value: '', label: t('wazuh_agents.choose_device') }, ...options]}
					/>{/snippet}
			</Field>
		</form>
	{/if}
	{#if error}<States kind="error" message={error} />{/if}
	{#snippet footer()}
		<Button onclick={onclose} disabled={busy}>{t('actions.cancel')}</Button>
		<Button variant="primary" type="submit" form="wazuh-link-device" {busy} disabled={!selected}
			>{t('wazuh_agents.link_device')}</Button
		>
	{/snippet}
</Sheet>

<style>
	form {
		display: grid;
		gap: var(--space-3);
	}
</style>
