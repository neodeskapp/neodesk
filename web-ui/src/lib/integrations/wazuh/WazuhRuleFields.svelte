<!--
  What an alert rule of the type "Wazuh alert" matches: the lowest level,
  Wazuh rule groups, rule ids and MITRE technique ids (any of each, empty
  for all), the three switches and the brake. Each says what it does.
-->
<script lang="ts">
	import { formatDuration, formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import { MAX_BRAKE, MAX_LIST, type WazuhRuleField, type WazuhRuleValues } from './alerts.ts';

	let {
		values = $bindable(),
		error,
		importing,
		cooldownSeconds
	}: {
		values: WazuhRuleValues;
		/** The field the last check refused, with the value it refused */
		error?: { field: WazuhRuleField; value?: string } | null;
		/** Whether a connection imports alerts now; null until the server said */
		importing: boolean | null;
		/** The rule's cooldown */
		cooldownSeconds: number;
	} = $props();

	function errorOf(field: WazuhRuleField): string | undefined {
		if (error?.field !== field) return undefined;
		if (field === 'min_level') return t('wazuh_alerts.rule_level_invalid');
		if (field === 'brake_per_hour_count')
			return t('wazuh_alerts.rule_brake_invalid', { max: formatNumber(MAX_BRAKE) });
		if (error.value !== undefined) return t('wazuh_alerts.rule_value_invalid', { value: error.value });
		return t('wazuh_alerts.rule_list_too_long', { max: formatNumber(MAX_LIST) });
	}
</script>

{#if importing === false}<Notice tone="warning" message={t('wazuh_alerts.rule_import_off')} />{/if}
<p class="cooldown">{t('wazuh_alerts.rule_cooldown', { duration: formatDuration(cooldownSeconds) })}</p>
<Field
	label={t('wazuh_alerts.min_level')}
	hint={t('wazuh_alerts.rule_level_hint')}
	error={errorOf('min_level')}
	width="short"
>
	{#snippet children(f)}
		<Input {...f} type="number" min={0} max={16} step={1} bind:value={values.min_level} />
	{/snippet}
</Field>
<Field
	label={t('wazuh_alerts.groups')}
	hint={t('wazuh_alerts.rule_groups_hint')}
	error={errorOf('groups')}
	width="host"
>
	{#snippet children(f)}
		<Input {...f} class="mono" autocomplete="off" spellcheck={false} bind:value={values.groups} />
	{/snippet}
</Field>
<Field
	label={t('wazuh_alerts.rule_ids')}
	hint={t('wazuh_alerts.rule_ids_hint')}
	error={errorOf('rule_ids')}
	width="host"
>
	{#snippet children(f)}
		<Input {...f} class="mono" autocomplete="off" spellcheck={false} bind:value={values.rule_ids} />
	{/snippet}
</Field>
<Field
	label={t('wazuh_alerts.mitre')}
	hint={t('wazuh_alerts.rule_mitre_hint')}
	error={errorOf('mitre_ids')}
	width="host"
>
	{#snippet children(f)}
		<Input {...f} class="mono" autocomplete="off" spellcheck={false} bind:value={values.mitre_ids} />
	{/snippet}
</Field>
<Checkbox
	label={t('wazuh_alerts.rule_unlinked')}
	hint={t('wazuh_alerts.rule_unlinked_hint')}
	bind:checked={values.unlinked}
/>
<Checkbox
	label={t('wazuh_alerts.rule_neodesk_events')}
	hint={t('wazuh_alerts.rule_neodesk_events_hint')}
	bind:checked={values.neodesk_events}
/>
<Checkbox
	label={t('wazuh_alerts.rule_open_ticket')}
	hint={t('wazuh_alerts.rule_open_ticket_hint')}
	bind:checked={values.open_ticket}
/>
<Field
	label={t('wazuh_alerts.rule_brake')}
	hint={t('wazuh_alerts.rule_brake_hint')}
	error={errorOf('brake_per_hour_count')}
	width="short"
>
	{#snippet children(f)}
		<Input {...f} type="number" min={1} max={MAX_BRAKE} step={1} bind:value={values.brake_per_hour_count} />
	{/snippet}
</Field>

<style>
	.cooldown {
		margin: 0;
		color: var(--text-secondary);
	}
</style>
