<!--
  Tags as fields: the preview of GET /api/device-fields/tag-conversion.
  One row per tag name (name:value tags, any letter case): a check box, the
  key and name of the text field it becomes (both can be changed), how many
  devices have it, a few of its values, and the devices that keep it from
  being converted (two values, or one too long), which can't be ticked.
  Convert creates the ticked fields for the whole server and sets each
  device's value from its tag. The tags stay as they are.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { convertTags, tagPreview, type Limits, type TagGroup } from '#lib/api/deviceFields.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { plural, t, tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import States from '#lib/ui/States.svelte';
	import { toast } from '#lib/ui/toasts.svelte.ts';
	import { conversionBody, conversionProblems, conversionRows, hasProblems, type TagRow } from './tags.ts';
	import { problemText } from './words.ts';

	interface Props {
		limits: Limits;
		/** Keys the fields of the server and every organization have */
		taken: ReadonlySet<string>;
		onclose: () => void;
		/** Fields were created */
		ondone: () => Promise<void> | void;
	}

	let { limits, taken, onclose, ondone }: Props = $props();

	const SHOWN_VALUES = 5;

	let groups = $state.raw<TagGroup[]>([]);
	let rows = $state<TagRow[]>([]);
	let fieldCount = $state(0);
	let maxFields = $state(0);
	let loading = $state(true);
	let loadError = $state('');
	let busy = $state(false);
	let saveError = $state('');

	async function load() {
		loading = true;
		loadError = '';
		try {
			const p = await tagPreview();
			groups = p.groups;
			rows = conversionRows(p.groups);
			fieldCount = p.fieldCount;
			maxFields = p.maxFields;
		} catch (err) {
			loadError = err instanceof Error && err.message ? err.message : t('errors.server_error');
		} finally {
			loading = false;
		}
	}

	onMount(() => void load());

	const lim = $derived({ ...limits, fields: maxFields || limits.fields });
	const problems = $derived(conversionProblems(rows, taken, lim, fieldCount));
	const ticked = $derived(rows.filter((r) => r.on && !r.blocked).length);
	/** Checks show once the admin tried to convert */
	let tried = $state(false);

	async function convert() {
		tried = true;
		saveError = '';
		if (hasProblems(problems) || busy) return;
		busy = true;
		try {
			const done = await convertTags(conversionBody(rows));
			toast.success(
				tf('customfields.tags_done', '{fields} fields created with {values} values.', {
					fields: formatNumber(done.fields.length),
					values: formatNumber(done.values)
				})
			);
			await ondone();
		} catch (err) {
			saveError = err instanceof Error && err.message ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}

	const deviceCount = (n: number) =>
		plural(n, {
			one: tf('customfields.tags_devices_one', '{count} device', { count: formatNumber(n) }),
			other: tf('customfields.tags_devices_many', '{count} devices', { count: formatNumber(n) })
		});
	const deviceName = (d: { device_id: string; name: string }) =>
		d.name ? `${d.name} (${d.device_id})` : d.device_id;
</script>

<Sheet
	title={tf('customfields.tags_button', 'Turn tags into fields')}
	subtitle={tf(
		'customfields.tags_desc',
		"Tags written as name:value, such as customer:Acme, become a text field of the whole server per name, with each device's value taken from its tag. The tags stay as they are."
	)}
	status={saveError}
	statusTone={saveError ? 'error' : 'neutral'}
	class="tag-conversion-sheet"
	wide
	{onclose}
>
	{#if loading}
		<States kind="loading" />
	{:else if loadError}
		<States kind="error" message={loadError} onretry={() => void load()} />
	{:else if !groups.length}
		<p class="state">
			{tf('customfields.tags_none', 'No device has a tag written as name:value.')}
		</p>
	{:else}
		{#if tried && problems.full}
			<Notice
				tone="warning"
				message={tf(
					'customfields.tags_full',
					'The server has {count} of at most {max} fields. Tick fewer names.',
					{
						count: fieldCount,
						max: lim.fields
					}
				)}
			/>
		{/if}
		<ul class="tag-rows" data-search-skip>
			{#each rows as r, i (r.name)}
				{@const g = groups[i]}
				{#if g}
					<li class={['tag-row', r.blocked && 'is-blocked']}>
						<Checkbox
							label={tf('customfields.tags_convert', 'Convert {name}', { name: r.name })}
							disabled={r.blocked || busy}
							bind:checked={r.on}
						/>
						<div class="tag-facts">
							<span>{deviceCount(g.devices.length)}</span>
							<span class="tag-values">
								{g.values.slice(0, SHOWN_VALUES).join(', ')}{g.values.length > SHOWN_VALUES
									? ' ' +
										tf('customfields.tags_more_values', 'and {count} more', {
											count: formatNumber(g.values.length - SHOWN_VALUES)
										})
									: ''}
							</span>
						</div>
						{#if r.blocked}
							<div class="tag-conflicts" role="note">
								<p>
									{g.conflicts.length
										? tf(
												'customfields.tags_conflict',
												'These devices have more than one value. Change their tags first:'
											)
										: tf(
												'customfields.tags_too_long',
												'These values are longer than a text field takes. Change the tags first:'
											)}
								</p>
								<ul>
									{#each [...g.conflicts, ...g.too_long] as d (d.device_id)}
										<li>{deviceName(d)}: {d.values.join(', ')}</li>
									{/each}
								</ul>
							</div>
						{:else if r.on}
							<div class="tag-inputs">
								<label class="tag-input">
									<span>{tf('customfields.label', 'Name')}</span>
									<Input
										small
										maxlength={limits.label}
										autocomplete="off"
										invalid={tried && !!problems.labels[r.name]}
										bind:value={r.label}
									/>
									{#if tried && problems.labels[r.name]}<span class="tag-error"
											>{problemText(problems.labels[r.name], limits)}</span
										>{/if}
								</label>
								<label class="tag-input">
									<span>{tf('customfields.key', 'Key')}</span>
									<Input
										small
										class="mono"
										maxlength={limits.key}
										autocomplete="off"
										spellcheck={false}
										invalid={tried && !!problems.keys[r.name]}
										bind:value={r.key}
									/>
									{#if tried && problems.keys[r.name]}<span class="tag-error"
											>{problemText(problems.keys[r.name], limits)}</span
										>{:else if g.existing_key && r.key === g.key}<span class="tag-note"
											>{tf('customfields.tags_existing', 'A field has the key {key} already.', {
												key: g.existing_key
											})}</span
										>{/if}
								</label>
							</div>
						{/if}
					</li>
				{/if}
			{/each}
		</ul>
	{/if}
	{#snippet footer()}
		<Button class="sheet-footer-start" onclick={onclose}>{t('actions.cancel')}</Button>
		<Button
			variant="primary"
			{busy}
			disabled={loading || !!loadError || !ticked}
			onclick={() => void convert()}
			>{plural(ticked, {
				one: tf('customfields.tags_create_one', 'Create {count} field', { count: formatNumber(ticked) }),
				other: tf('customfields.tags_create_many', 'Create {count} fields', { count: formatNumber(ticked) })
			})}</Button
		>
	{/snippet}
</Sheet>

<style>
	.state {
		margin: 0;
		color: var(--text-muted);
	}
	.tag-rows {
		display: flex;
		flex-direction: column;
		margin: var(--space-3) 0 0;
		padding: 0;
		list-style: none;
	}
	.tag-row {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-3) 0;
		border-top: 1px solid var(--border);
	}
	.tag-row:first-child {
		border-top: 0;
	}
	.tag-facts {
		display: flex;
		flex-wrap: wrap;
		gap: 0 var(--space-3);
		padding-inline-start: var(--space-6);
		color: var(--text-muted);
		font-size: var(--text-sm);
	}
	.tag-values {
		overflow-wrap: anywhere;
	}
	.tag-conflicts {
		padding-inline-start: var(--space-6);
		color: var(--warning-text, var(--text));
		font-size: var(--text-sm);
	}
	.tag-conflicts p {
		margin: 0;
	}
	.tag-conflicts ul {
		margin: var(--space-1) 0 0;
		padding-inline-start: var(--space-5);
	}
	.tag-inputs {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr));
		gap: var(--space-2) var(--space-4);
		padding-inline-start: var(--space-6);
	}
	.tag-input {
		display: flex;
		flex-direction: column;
		gap: 2px;
		font-size: var(--text-sm);
	}
	.tag-input :global(.form-input.mono) {
		font-family: var(--mono);
	}
	.tag-error {
		color: var(--danger-text, var(--danger));
	}
	.tag-note {
		color: var(--text-muted);
	}
</style>
