<!--
  Wazuh's active response on a device's agent: the stock commands its
  manager offers (read from the manager, never typed in) with the program
  each runs, the field the chosen one reads, and a confirmation that names
  what runs where and for which address or account. A new command or value
  clears the confirmation. Wazuh doesn't end a command NeoDesk sends: a
  lasting one says it stays until someone undoes it on the device. Needs
  device.isolate, as the server checks. A manager that can't (Wazuh 5, no
  linked agent) says why.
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
	/** What the command acts on, for the confirmation: the address or account typed */
	const target = $derived(
		(chosen?.fields ?? [])
			.map((f) => (values[f.name] ?? '').trim())
			.filter(Boolean)
			.join(', ')
	);
	// A yes given for one command and value is no yes for another
	$effect(() => {
		void command;
		void target;
		confirmed = false;
	});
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
		<Field
			label={t('auto_response.ar_command')}
			hint={chosen?.executable
				? t('auto_response.ar_executable', { executable: chosen.executable })
				: undefined}
		>
			{#snippet children(f)}<Select
					{...f}
					options={offer?.commands.map((c) => ({ value: c.name, label: c.name })) ?? []}
					bind:value={command}
				/>{/snippet}
		</Field>
		{#if chosen?.lasting}<Notice tone="warning" message={t('auto_response.ar_lasting')} />{/if}
		{#each chosen?.fields ?? [] as field (field.name)}
			<Field label={t(`auto_response.ar_field_${field.kind}`)} width="host">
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
			label={target
				? t('auto_response.ar_confirm_target', { command, agent: agentName, target })
				: t('auto_response.ar_confirm', { command, agent: agentName })}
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
