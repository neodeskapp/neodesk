<!--
  Automatic responses (/automation?tab=responses): the fence of automatic
  isolation (off by default; switching it on asks for a confirmation that
  says what it means, and needs device.isolate as the server checks), its
  caps per hour, the rule on the server itself that bans an address after
  many failed sign-ins, and the log of what rules and workflows did by
  themselves, recorded in a dry run, or were kept from doing.
-->
<script lang="ts">
	import {
		getAutoResponses,
		setResponseFence,
		type AutoResponseEntry,
		type FenceBody,
		type ResponseFence
	} from '#lib/api/automation.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import SegmentedFilter from '#lib/ui/SegmentedFilter.svelte';
	import Switch from '#lib/ui/Switch.svelte';
	import Table from '#lib/ui/Table.svelte';
	import type { Column } from '#lib/ui/table.ts';
	import Time from '#lib/ui/Time.svelte';
	import { confirm } from '#lib/ui/dialogs.svelte.ts';
	import { toast } from '#lib/ui/toasts.svelte.ts';
	import { outcomeLabel, outcomeTone, FENCE_LIMITS } from '#lib/rules/responses.ts';
	import Status from '#lib/ui/Status.svelte';

	let { canEdit }: { canEdit: boolean } = $props();

	const message = (err: unknown) => (err instanceof Error ? err.message : '');

	let fence = $state<ResponseFence | null>(null);
	let entries = $state.raw<AutoResponseEntry[]>([]);
	let loaded = $state(false);
	let loadError = $state<string | null>(null);
	let outcome = $state('');
	let saving = $state(false);
	let perHour = $state<number | null>(null);
	let perSource = $state<number | null>(null);
	let banMinutes = $state<number | null>(null);

	async function load() {
		try {
			const got = await getAutoResponses({ outcome: outcome || undefined });
			fence = got.fence;
			entries = got.entries;
			perHour = got.fence.per_hour_count;
			perSource = got.fence.per_source_hour_count;
			banMinutes = got.fence.ban_minutes;
			loadError = null;
		} catch (err) {
			loadError = `${t('auto_response.load_failed')} ${message(err)}`.trim();
		} finally {
			loaded = true;
		}
	}
	$effect(() => {
		void outcome;
		void load();
	});

	async function save(body: FenceBody) {
		saving = true;
		try {
			fence = await setResponseFence(body);
			perHour = fence.per_hour_count;
			perSource = fence.per_source_hour_count;
			banMinutes = fence.ban_minutes;
			toast.success(t('auto_response.saved'));
		} catch (err) {
			toast.error(`${t('auto_response.save_failed')} ${message(err)}`.trim());
		} finally {
			saving = false;
		}
	}

	async function toggleIsolation(on: boolean) {
		if (!on) return save({ auto_isolate: false });
		const ok = await confirm({
			title: t('auto_response.confirm_title'),
			message: t('auto_response.confirm_message', {
				per_hour: formatNumber(perHour ?? FENCE_LIMITS.perHour),
				per_source: formatNumber(perSource ?? FENCE_LIMITS.perSource)
			}),
			confirmLabel: t('auto_response.confirm_on'),
			danger: true
		});
		if (ok) await save({ auto_isolate: true, confirm: true });
	}

	const capsInvalid = $derived(
		!Number.isInteger(perHour) ||
			!Number.isInteger(perSource) ||
			(perHour ?? 0) < 1 ||
			(perHour ?? 0) > FENCE_LIMITS.max ||
			(perSource ?? 0) < 1 ||
			(perSource ?? 0) > (perHour ?? 0)
	);
	const banInvalid = $derived(
		!Number.isInteger(banMinutes) || (banMinutes ?? 0) < 5 || (banMinutes ?? 0) > FENCE_LIMITS.banMax
	);

	const outcomeOptions = $derived([
		{ value: '', label: t('auto_response.outcome_all') },
		...(['issued', 'dry_run', 'refused', 'skipped', 'capped'] as const).map((o) => ({
			value: o,
			label: outcomeLabel(t, o)
		}))
	]);

	const columns = $derived<Column<AutoResponseEntry>[]>([
		{ id: 'time', label: t('auto_response.col_time'), cell: timeCell, sortValue: (e) => e.created_at },
		{ id: 'device', label: t('auto_response.col_device'), cell: deviceCell, sortValue: (e) => e.device_id },
		{ id: 'action', label: t('auto_response.col_action'), cell: actionCell, sortValue: (e) => e.action },
		{ id: 'source', label: t('auto_response.col_source'), cell: sourceCell, sortValue: (e) => e.source_name },
		{ id: 'outcome', label: t('auto_response.col_outcome'), cell: outcomeCell, sortValue: (e) => e.outcome }
	]);
</script>

{#snippet timeCell(e: AutoResponseEntry)}<Time value={e.created_at} />{/snippet}
{#snippet deviceCell(e: AutoResponseEntry)}{e.device_id || '–'}{/snippet}
{#snippet actionCell(e: AutoResponseEntry)}<span class="mono">{e.action}</span>{#if e.until}<span
			class="cell-sub">{t('auto_response.until')} <Time value={e.until} /></span
		>{/if}{/snippet}
{#snippet sourceCell(e: AutoResponseEntry)}<span>{e.source_name || e.source}</span><span class="cell-sub"
		>{t('auto_response.as_account', { name: e.account })}{#if e.alert}: {e.alert}{/if}</span
	>{/snippet}
{#snippet outcomeCell(e: AutoResponseEntry)}<Status
		tone={outcomeTone(e.outcome)}
		label={outcomeLabel(t, e.outcome)}
	/>{#if e.reason}<span class="cell-sub">{e.reason}</span>{/if}{/snippet}

<div class="panel">
	<p class="note">{t('auto_response.note')}</p>
	{#if loadError}<Notice tone="danger" message={loadError} />{/if}
	{#if fence}
		<section class="block" aria-labelledby="fence-title">
			<h3 id="fence-title">{t('auto_response.fence_title')}</h3>
			<Switch
				label={t('auto_response.auto_isolate')}
				hint={t('auto_response.auto_isolate_hint')}
				checked={fence.auto_isolate}
				disabled={!canEdit || saving}
				onchange={(e) => void toggleIsolation(e.currentTarget.checked)}
			/>
			<div class="row">
				<Field label={t('auto_response.per_hour')} width="short">
					{#snippet children(f)}<Input
							{...f}
							type="number"
							min={1}
							max={FENCE_LIMITS.max}
							step={1}
							disabled={!canEdit}
							bind:value={perHour}
						/>{/snippet}
				</Field>
				<Field label={t('auto_response.per_source')} width="short">
					{#snippet children(f)}<Input
							{...f}
							type="number"
							min={1}
							max={FENCE_LIMITS.max}
							step={1}
							disabled={!canEdit}
							bind:value={perSource}
						/>{/snippet}
				</Field>
			</div>
			{#if canEdit}
				<div class="buttons">
					<Button
						disabled={saving || capsInvalid}
						onclick={() => void save({ per_hour_count: perHour ?? 0, per_source_hour_count: perSource ?? 0 })}
						>{t('auto_response.save_caps')}</Button
					>
				</div>
				{#if capsInvalid}<p class="error">
						{t('auto_response.caps_invalid', { max: formatNumber(FENCE_LIMITS.max) })}
					</p>{/if}
			{/if}
		</section>
		<section class="block" aria-labelledby="ban-title">
			<h3 id="ban-title">{t('auto_response.ban_title')}</h3>
			<Switch
				label={t('auto_response.ban_on')}
				hint={t('auto_response.ban_hint')}
				checked={fence.ban_failed_signins}
				disabled={!canEdit || saving}
				onchange={(e) => void save({ ban_failed_signins: e.currentTarget.checked })}
			/>
			<Field label={t('auto_response.ban_minutes')} width="short">
				{#snippet children(f)}<Input
						{...f}
						type="number"
						min={5}
						max={FENCE_LIMITS.banMax}
						step={1}
						disabled={!canEdit}
						bind:value={banMinutes}
					/>{/snippet}
			</Field>
			{#if canEdit}
				<div class="buttons">
					<Button disabled={saving || banInvalid} onclick={() => void save({ ban_minutes: banMinutes ?? 0 })}
						>{t('auto_response.save_ban')}</Button
					>
				</div>
			{/if}
		</section>
	{/if}
	<section class="block" aria-labelledby="log-title">
		<h3 id="log-title">{t('auto_response.log_title')}</h3>
		<SegmentedFilter
			label={t('auto_response.col_outcome')}
			options={outcomeOptions}
			value={outcome}
			onchange={(v: string) => (outcome = v)}
		/>
		<Table
			rows={entries}
			{columns}
			key={(e) => e.id}
			label={t('auto_response.log_title')}
			loading={!loaded}
			loadingText={t('auto_response.loading')}
			error={loadError}
			onretry={() => void load()}
			emptyText={t('auto_response.log_empty')}
		/>
	</section>
</div>

<style>
	.block {
		display: grid;
		gap: 12px;
		margin-top: 16px;
	}
	.block h3 {
		margin: 0;
		font-size: 1rem;
	}
	.buttons {
		display: flex;
	}
	.row {
		display: flex;
		flex-wrap: wrap;
		gap: 16px;
	}
	.error {
		margin: 0;
		color: var(--danger-text, var(--text-danger));
	}
	.mono {
		font-family: var(--font-mono);
	}
</style>
