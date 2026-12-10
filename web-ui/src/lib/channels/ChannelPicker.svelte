<!--
  Pick notification channels (Settings > Integrations): a checkbox for
  each channel by name, its service under it, a switched-off channel
  marked as such. A picked id that no channel has any more shows as
  "Deleted channel" and can be unticked. Without any channel: one
  sentence, with the link to Settings > Integrations for accounts that
  may follow it (server.config), else who can set one up.

  The group is named by `label` (shown above it, with `hint` under it) or
  by `labelledby` (a SettingRow with `group` gives its name's id). The
  value is the picked ids, in the order they were ticked.
  <ChannelPicker channels={list} bind:value={ids} label="Channels" testid="rule-channels" />
-->
<script lang="ts">
	import type { ChannelName } from '#lib/api/channels.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import ChoiceList, { type Choice } from '#lib/ui/ChoiceList.svelte';
	import { pickerEntries, serviceName } from './model.ts';

	interface Props {
		/** The channels; null while they load */
		channels: readonly ChannelName[] | null;
		/** Why they could not be loaded */
		error?: string;
		value?: string[];
		label?: string;
		hint?: string;
		labelledby?: string;
		describedby?: string;
		disabled?: boolean;
		testid?: string;
		onchange?: (ids: string[]) => void;
	}

	let {
		channels,
		error = '',
		value = $bindable([]),
		label,
		hint,
		labelledby,
		describedby,
		disabled = false,
		testid,
		onchange
	}: Props = $props();

	const uid = $props.id();
	const labelId = $derived(labelledby ?? `${uid}-label`);
	const hintId = `${uid}-hint`;
	const describedBy = $derived([describedby, hint && hintId].filter(Boolean).join(' ') || undefined);

	const entries = $derived(channels ? pickerEntries(channels, value) : []);
	const choices = $derived<Choice<string>[]>(
		entries.map((e) => ({
			value: e.id,
			title: e.deleted ? t('channels.pick.deleted') : e.name,
			description: e.deleted
				? t('channels.pick.deleted_hint')
				: e.enabled
					? serviceName(e.kind)
					: t('channels.pick.switched_off', { service: serviceName(e.kind) })
		}))
	);
	const canSetUp = $derived(can('server.config'));

	/** A tick adds the channel at the end, an untick takes it out */
	function pick(id: string, on: boolean) {
		const next = value.filter((v) => v !== id);
		if (on) next.push(id);
		value = next;
		onchange?.(next);
	}
</script>

<div class="channel-picker" data-testid={testid}>
	{#if label && !labelledby}<p class="form-label" id={labelId}>{label}</p>{/if}
	{#if error}
		<p class="picker-note is-error" role="alert">{error}</p>
	{:else if !channels}
		<p class="picker-note">{t('channels.pick.loading')}</p>
	{:else if !choices.length}
		<p class="picker-note" id="{uid}-none">
			{t('channels.pick.none')}
			{#if canSetUp}<a href={link('/settings?tab=integrations')}>{t('channels.pick.set_up')}</a>{:else}{t(
					'channels.pick.set_up_admin'
				)}{/if}
		</p>
	{:else}
		<ChoiceList
			type="checkbox"
			{choices}
			labelledby={labelId}
			describedby={describedBy}
			{disabled}
			selected={value}
			onchange={pick}
		/>
	{/if}
	{#if hint && choices.length}<p class="form-hint" id={hintId}>{hint}</p>{/if}
</div>

<style>
	.channel-picker {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.form-label {
		margin: 0;
		font-weight: var(--strong);
		color: var(--text);
	}
	.form-hint,
	.picker-note {
		margin: 0;
		color: var(--text-muted);
		font-size: var(--text-sm);
	}
	.picker-note.is-error {
		color: var(--danger);
	}
</style>
