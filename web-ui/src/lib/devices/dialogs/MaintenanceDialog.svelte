<!--
  Start maintenance on one or more devices from the device list: a name,
  how long (30 min, 1 h, 2 h, 4 h or a custom number of minutes) and a
  note. The window starts now; the alerts of these devices are held until
  it ends and its grace time is over. The action owns the request; a
  refusal shows in the status line and the dialog stays open.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import type { WindowBody } from '#lib/api/maintenance.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import {
		DEFAULT_GRACE,
		lengthText,
		MAX_MINUTES,
		MAX_NAME,
		MAX_NOTE,
		startBody,
		START_MINUTES,
		type StartValues
	} from '#lib/maintenance/model.ts';
	import Button from '#lib/ui/Button.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import Field from '#lib/ui/Field.svelte';
	import FormStatus from '#lib/ui/FormStatus.svelte';
	import Input from '#lib/ui/Input.svelte';
	import ShowWhen from '#lib/ui/ShowWhen.svelte';
	import Textarea from '#lib/ui/Textarea.svelte';
	import ChoiceSegments from '#lib/ui/settings/ChoiceSegments.svelte';
	import { deviceLabel, type DeviceLike } from '../model.ts';

	let {
		devices,
		start,
		settle
	}: {
		devices: DeviceLike[];
		start: (body: WindowBody) => Promise<void>;
		settle: (done: true | null) => void;
	} = $props();

	const uid = $props.id();
	const formId = `${uid}-form`;
	const one = untrack(() => (devices.length === 1 ? devices[0] : null));

	let values = $state<StartValues>({ name: t('maintenance.default_name'), preset: 60, custom: 90, note: '' });
	let errors = $state<{ name?: string; custom?: string; note?: string }>({});
	let busy = $state(false);
	let error = $state('');

	const presetOptions = $derived([
		...START_MINUTES.map((m) => ({ value: String(m), label: lengthText(m) })),
		{ value: '0', label: t('maintenance.custom'), controls: `${uid}-custom` }
	]);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		const check = startBody(
			devices.map((d) => d.id),
			values
		);
		if (!check.ok) {
			errors = { [check.field]: t(`maintenance.err_${check.field}_${check.reason}`) };
			return;
		}
		errors = {};
		busy = true;
		error = '';
		try {
			await start(check.body);
			settle(true);
		} catch (err) {
			error = err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
	}
</script>

<Dialog
	title={one
		? t('maintenance.start_title_one', { name: deviceLabel(one) })
		: t('maintenance.start_title_many', { count: formatNumber(devices.length) })}
	message={t('maintenance.start_desc', { grace: lengthText(DEFAULT_GRACE) })}
	onclose={() => settle(null)}
>
	<form id={formId} class="maintenance-start" onsubmit={submit} novalidate>
		<Field label={t('maintenance.name')} error={errors.name} width="host" required>
			{#snippet children(f)}
				<Input {...f} maxlength={MAX_NAME} autocomplete="off" bind:value={values.name} />
			{/snippet}
		</Field>
		<div class="group">
			<p class="group-label" id="{uid}-length-label">{t('maintenance.duration')}</p>
			<ChoiceSegments
				id="{uid}-length"
				labelledby="{uid}-length-label"
				options={presetOptions}
				value={String(values.preset)}
				onchange={(v) => (values.preset = Number(v))}
			/>
		</div>
		<ShowWhen id="{uid}-custom" when={values.preset === 0}>
			<Field
				label={t('maintenance.custom_minutes')}
				hint={t('maintenance.length_hint')}
				error={errors.custom}
			>
				{#snippet children(f)}
					<Input
						{...f}
						type="number"
						width="short"
						min={1}
						max={MAX_MINUTES}
						inputmode="numeric"
						bind:value={values.custom}
					/>
				{/snippet}
			</Field>
		</ShowWhen>
		<Field label={t('maintenance.note_label')} hint={t('maintenance.note_hint')} error={errors.note}>
			{#snippet children(f)}
				<Textarea {...f} rows={2} maxlength={MAX_NOTE} bind:value={values.note} />
			{/snippet}
		</Field>
		<FormStatus message={error} tone="error" />
	</form>
	{#snippet footer()}
		<Button onclick={() => settle(null)}>{t('actions.cancel')}</Button>
		<Button variant="primary" type="submit" form={formId} icon="build" {busy}
			>{t('maintenance.start_button')}</Button
		>
	{/snippet}
</Dialog>

<style>
	/* One gap between the fields, as in a form section */
	.maintenance-start {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.maintenance-start > :global(.form-group) {
		margin: 0;
	}
	.group-label {
		margin: 0 0 var(--space-1);
		font-weight: var(--strong);
	}
</style>
