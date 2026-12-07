<!--
  The input for a value of a device field, by type: one line of text, a
  text area, a number, a date picker, a yes/no switch, a link, a choice
  list (one value) or check boxes (several). The value is the form's
  (model.ts ValueInput): text, 'yes'/'no'/'' for yes/no, labels for
  several choices. Put it in a Field and pass the Field's control props.

  A yes/no field without a value shows the switch off with "Not set"
  beside it; touching the switch sets yes or no, and Clear sets it back
  when the field is not required.
-->
<script lang="ts">
	import type { FieldDef } from '#lib/api/deviceFields.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Select, { type SelectOption } from '#lib/ui/Select.svelte';
	import Switch from '#lib/ui/Switch.svelte';
	import Textarea from '#lib/ui/Textarea.svelte';
	import { fieldChoiceLabel, fieldLabel } from './words.ts';
	import type { FieldLike, Limits, ValueInput } from './model.ts';

	interface Props {
		field: Pick<FieldLike, 'type' | 'multiple' | 'choices' | 'label'> &
			Partial<Pick<FieldDef, 'key' | 'kept_by'>>;
		value: ValueInput;
		limits: Pick<Limits, 'text' | 'value'>;
		id: string;
		describedby?: string | undefined;
		invalid?: boolean;
		required?: boolean | undefined;
		disabled?: boolean;
		/** Shown in an empty text input: the default value a device has without one */
		placeholder?: string;
	}

	let {
		field,
		value = $bindable(),
		limits,
		id,
		describedby,
		invalid = false,
		required = false,
		disabled = false,
		placeholder
	}: Props = $props();

	const text = $derived(Array.isArray(value) ? (value[0] ?? '') : value);
	const list = $derived(Array.isArray(value) ? value : value ? [value] : []);

	const options = $derived<SelectOption[]>([
		{ value: '', label: tf('customfields.not_set', 'Not set'), disabled: !!required && text !== '' },
		...field.choices.map((c) => ({ value: c.label, label: fieldChoiceLabel(field, c.label) }))
	]);

	function toggle(label: string, on: boolean) {
		value = on ? [...list.filter((l) => l !== label), label] : list.filter((l) => l !== label);
		// Keep the list's order, not the order of the clicks
		const order = field.choices.map((c) => c.label);
		value = [...value].sort((a, b) => order.indexOf(a) - order.indexOf(b));
	}
</script>

{#if field.type === 'longtext'}
	<Textarea
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		{placeholder}
		rows={3}
		maxlength={limits.value}
		bind:value={() => text, (v) => (value = v ?? '')}
	/>
{:else if field.type === 'number'}
	<Input
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		{placeholder}
		inputmode="decimal"
		autocomplete="off"
		width="short"
		bind:value={() => text, (v) => (value = String(v ?? ''))}
	/>
{:else if field.type === 'date'}
	<Input
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		type="date"
		width="medium"
		bind:value={() => text, (v) => (value = String(v ?? ''))}
	/>
{:else if field.type === 'link'}
	<Input
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		{placeholder}
		type="url"
		inputmode="url"
		autocomplete="off"
		spellcheck={false}
		maxlength={limits.value}
		bind:value={() => text, (v) => (value = String(v ?? ''))}
	/>
{:else if field.type === 'yesno'}
	<div class="yesno">
		<Switch
			{id}
			label={text === ''
				? tf('customfields.not_set', 'Not set')
				: text === 'yes'
					? t('common.yes')
					: t('common.no')}
			aria-describedby={describedby}
			{disabled}
			bind:checked={() => text === 'yes', (on) => (value = on ? 'yes' : 'no')}
		/>
		{#if text !== '' && !required && !disabled}
			<Button size="sm" variant="ghost" onclick={() => (value = '')}>{t('actions.clear')}</Button>
		{/if}
	</div>
{:else if field.type === 'choice' && field.multiple}
	<div class="choices" {id} role="group" aria-describedby={describedby} aria-label={fieldLabel(field)}>
		{#each field.choices as c (c.id)}
			<Checkbox
				label={fieldChoiceLabel(field, c.label)}
				inline
				{disabled}
				bind:checked={() => list.includes(c.label), (on) => toggle(c.label, on)}
			/>
		{/each}
	</div>
{:else if field.type === 'choice'}
	<Select
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		{options}
		bind:value={() => text, (v) => (value = String(v ?? ''))}
	/>
{:else}
	<Input
		{id}
		{describedby}
		{invalid}
		{required}
		{disabled}
		{placeholder}
		autocomplete="off"
		maxlength={limits.text}
		bind:value={() => text, (v) => (value = String(v ?? ''))}
	/>
{/if}

<style>
	.yesno {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	.choices {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-4);
	}
</style>
