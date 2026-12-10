<!--
  The device field values a token presets (device.fields_edit): every
  computer that joins with the token gets them, for the fields without a
  value on it yet. It lists the server's fields and those of the
  organization the token puts computers into (`org`), with a control per
  type; an empty control means no preset. Editing a token loads its
  presets (GET /api/panel/tokens/{id}/field-presets). The dialog sends
  presetBody(shown, values) with the token. Nothing shows without fields
  or the permission; a list the account can't read stays away.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import {
		listFieldDefs,
		presetFields,
		presetText,
		tokenPresets,
		type FieldDef,
		type PresetValue
	} from '#lib/api/deviceFieldTransfer.ts';
	import { fieldChoiceLabel, fieldLabel } from '#lib/devicefields/words.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Select from '#lib/ui/Select.svelte';

	let {
		tokenId,
		org,
		values = $bindable({}),
		shown = $bindable([]),
		loading = $bindable(false)
	}: {
		/** The token being edited, null for a new one */
		tokenId: string | null;
		/** The organization the token puts computers into, '' for none */
		org: string;
		/** Preset text by field key */
		values?: Record<string, string>;
		/** The fields shown, which the dialog sends */
		shown?: FieldDef[];
		/** The fields are still loading */
		loading?: boolean;
	} = $props();

	let fields = $state.raw<FieldDef[]>([]);

	onMount(() => {
		if (!can('device.fields_edit')) return;
		const ctl = new AbortController();
		loading = true;
		void (async () => {
			try {
				const [list, presets] = await Promise.all([
					listFieldDefs(ctl.signal),
					tokenId ? tokenPresets(tokenId, ctl.signal) : Promise.resolve({})
				]);
				const next: Record<string, string> = {};
				for (const [key, value] of Object.entries(presets)) next[key] = presetText(value as PresetValue);
				values = next;
				fields = list.fields;
			} catch {
				fields = [];
			} finally {
				loading = false;
			}
		})();
		return () => ctl.abort();
	});

	$effect(() => {
		shown = presetFields(fields, org);
	});

	const yesNo = $derived([
		{ value: '', label: t('customfields.preset_none') },
		{ value: 'true', label: t('common.yes') },
		{ value: 'false', label: t('common.no') }
	]);
	const choicesOf = (f: FieldDef) => [
		{ value: '', label: t('customfields.preset_none') },
		...(f.choices ?? []).map((c) => ({ value: c.label, label: fieldChoiceLabel(f, c.label) }))
	];
</script>

{#if shown.length}
	<fieldset class="token-presets">
		<legend>{t('customfields.presets_title')}</legend>
		<p class="text-muted">{t('customfields.presets_hint')}</p>
		{#each shown as f (f.id)}
			<Field
				label={fieldLabel(f)}
				hint={f.type === 'choice' && f.multiple ? t('customfields.preset_several_hint') : undefined}
			>
				{#snippet children(c)}
					{#if f.type === 'yesno'}
						<Select {...c} width="medium" options={yesNo} bind:value={values[f.key]} />
					{:else if f.type === 'choice' && !f.multiple}
						<Select {...c} width="medium" options={choicesOf(f)} bind:value={values[f.key]} />
					{:else}
						<Input
							{...c}
							type={f.type === 'date' ? 'date' : f.type === 'number' ? 'number' : 'text'}
							step={f.type === 'number' ? 'any' : undefined}
							autocomplete="off"
							bind:value={values[f.key]}
						/>
					{/if}
				{/snippet}
			</Field>
		{/each}
	</fieldset>
{/if}

<style>
	.token-presets {
		margin: 0 0 var(--space-4);
		padding: 0;
		border: 0;
		min-width: 0;
	}
	.token-presets legend {
		padding: 0;
		margin-bottom: var(--space-1);
		font-weight: var(--strong);
	}
	.token-presets p {
		margin: 0 0 var(--space-3);
	}
</style>
