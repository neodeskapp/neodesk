<!--
  Wazuh's active response on a device's agent: the stock commands its
  manager offers (read from the manager, never typed in), the field the
  chosen one reads, and a confirmation that names what runs where. Needs
  device.isolate, as the server checks. A manager that can't (Wazuh 5,
  no linked agent) says why.
-->
<script lang="ts">
	import { getActiveResponse, runActiveResponse, type ActiveResponseOffer } from '#lib/api/wazuh.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Select from '#lib/ui/Select.svelte';
	import States from '#lib/ui/States.svelte';
	import { toast } from '#lib/ui/toasts.svelte.ts';

	let {
		device,
		connection,
		agentName,
		onclose
	}: { device: string; connection: string; agentName: string; onclose: () => void } = $props();

	const message = (err: unknown) => (err instanceof Error ? err.message : '');
	let offer = $state.raw<ActiveResponseOffer | null>(null);
	let loadError = $state('');
	let command = $state('');
	let values = $state<Record<string, string>>({});
	let confirmed = $state(false);
	let running = $state(false);
	let runError = $state('');

	$effect(() => {
		const ctl = new AbortController();
		getActiveResponse(device, connection, ctl.signal).then(
			(got) => {
				offer = got;
				command = got.commands[0]?.name ?? '';
			},
			(err: unknown) => {
				if (!ctl.signal.aborted) loadError = `${t('auto_response.ar_load_failed')} ${message(err)}`.trim();
			}
		);
		return () => ctl.abort();
	});

	const chosen = $derived(offer?.commands.find((c) => c.name === command));
	const ready = $derived(
		!!chosen && confirmed && chosen.fields.every((f) => (values[f.name] ?? '').trim() !== '') && !running
	);

	async function run() {
		if (!chosen || !offer) return;
		running = true;
		runError = '';
		try {
			const fields: Record<string, string> = {};
			for (const f of chosen.fields) fields[f.name] = (values[f.name] ?? '').trim();
			await runActiveResponse(device, {
				command: chosen.name,
				fields,
				connection_id: offer.connection_id,
				confirm: true
			});
			toast.success(t('auto_response.ar_sent', { command: chosen.name }));
			onclose();
		} catch (err) {
			runError = `${t('auto_response.ar_failed')} ${message(err)}`.trim();
		} finally {
			running = false;
		}
	}
</script>

<Dialog title={t('auto_response.ar_title', { agent: agentName })} {onclose}>
	{#if loadError}
		<Notice tone="danger" message={loadError} />
	{:else if !offer}
		<States kind="loading" />
	{:else if offer.state !== 'available'}
		<Notice tone="warning" message={offer.reason || t(`auto_response.ar_state_${offer.state}`)} />
	{:else}
		<p>{t('auto_response.ar_intro')}</p>
		<Field label={t('auto_response.ar_command')}>
			{#snippet children(f)}<Select
					{...f}
					options={offer?.commands.map((c) => ({ value: c.name, label: c.name })) ?? []}
					bind:value={command}
				/>{/snippet}
		</Field>
		{#each chosen?.fields ?? [] as field (field.name)}
			<Field
				label={t(`auto_response.ar_field_${field.kind}`)}
				width="host"
			>
				{#snippet children(f)}<Input
						{...f}
						class="mono"
						autocomplete="off"
						spellcheck={false}
						bind:value={values[field.name]}
					/>{/snippet}
			</Field>
		{/each}
		<Checkbox
			label={t('auto_response.ar_confirm', { command: command, agent: agentName })}
			bind:checked={confirmed}
		/>
		{#if runError}<Notice tone="danger" message={runError} />{/if}
	{/if}
	{#snippet footer()}
		<Button onclick={onclose}>{t('common.cancel')}</Button>
		{#if offer?.state === 'available'}
			<Button variant="danger" disabled={!ready} onclick={() => void run()}
				>{t('auto_response.ar_run')}</Button
			>
		{/if}
	{/snippet}
</Dialog>
