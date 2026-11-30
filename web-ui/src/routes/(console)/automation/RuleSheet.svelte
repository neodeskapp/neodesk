<!--
  Create or edit an alert rule: name and description, what it watches
  (condition; comparison and threshold with its unit for every kind but
  Custom; all devices or one), and the alert (severity, on or off). The
  condition's help says when the server checks it; the device ID field
  shows only for "One device". Enter in a field saves; refusals go on the
  field and in the status line.

  Recipients: mail addresses (one field, separated by commas or line
  breaks, each checked as the server checks it) and the notification
  channels the rule's alerts go to besides those that take every alert.
  Saving writes the rule, then its channels when they changed; when only
  the rule took, the status line says so and the sheet stays open (a
  second Save updates the rule it just made).

  Quiet hours (off by default): days, from and to, time zone (the
  server's by default), whether a summary goes out when they end, and
  which severities go out at once anyway. Saved after the rule and its
  channels with PUT when they changed, removed with DELETE when switched
  off.

  Unticking Enabled on a rule that is on asks first whether a pause would
  do (SnoozeDialog). A pause picked keeps the rule on and is saved right
  after the rule; "Turn off for good" unticks it.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import {
		clearQuietHours,
		createRule,
		pauseRule,
		setQuietHours,
		updateRule,
		type AlertRule,
		type QuietHoursBody
	} from '#lib/api/automation.ts';
	import { getRuleChannels, listChannels, setRuleChannels, type ChannelName } from '#lib/api/channels.ts';
	import ChannelPicker from '#lib/channels/ChannelPicker.svelte';
	import { sameIds } from '#lib/channels/model.ts';
	import { link } from '#lib/nav.ts';
	import { formatDate } from '#lib/i18n/format.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import {
		BYPASS_CHOICES,
		quietBody,
		quietForm,
		sameQuiet,
		WEEKDAYS,
		type QuietCheck,
		type Weekday
	} from '#lib/maintenance/quiet-hours.ts';
	import { snoozeQuestion, type SnoozeAnswer } from '#lib/maintenance/rule-snooze.ts';
	import { timeZoneOptions } from '#lib/people/time-zones.ts';
	import SnoozeDialog from '#lib/maintenance/SnoozeDialog.svelte';
	import {
		CONDITION_TYPES,
		checkedWhenKey,
		labelFor,
		OPERATORS,
		ruleBody,
		ruleValues,
		SEVERITIES,
		unitKey
	} from '#lib/rules/automation.ts';
	import Button from '#lib/ui/Button.svelte';
	import ChoiceSegments from '#lib/ui/settings/ChoiceSegments.svelte';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Field from '#lib/ui/Field.svelte';
	import FormSection from '#lib/ui/FormSection.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Select from '#lib/ui/Select.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import Textarea from '#lib/ui/Textarea.svelte';
	import ShowWhen from '#lib/ui/ShowWhen.svelte';
	import { createForm, FormError } from '#lib/ui/form.svelte.ts';
	import { toast } from '#lib/ui/toasts.svelte.ts';

	let {
		rule,
		onclose,
		onsaved,
		onchanged
	}: {
		rule: AlertRule | null;
		onclose: () => void;
		onsaved: () => void;
		/** The rule was saved but the sheet stays open (its channels were not) */
		onchanged?: () => void;
	} = $props();

	const uid = $props.id();
	const limitId = `${uid}-limit`;
	const deviceId = `${uid}-device`;

	/* ── Quiet hours: saved after the rule ── */

	let quiet = $state(untrack(() => quietForm(rule?.quiet_hours)));
	/** The quiet hours as the server has them; null for none */
	let storedQuiet = $state.raw<QuietHoursBody | null>(
		untrack(() => {
			const qh = rule?.quiet_hours;
			if (!qh) return null;
			return {
				days: qh.days,
				start_time: qh.start_time,
				end_time: qh.end_time,
				time_zone: qh.time_zone,
				summary: qh.summary === 'drop' ? 'drop' : 'send',
				bypass_severity: qh.bypass_severity
			};
		})
	);
	let quietError = $state<{ field: string; message: string } | null>(null);

	function quietMessage(check: QuietCheck & { ok: false }): string {
		if (check.field === 'days') return t('maintenance.rule_quiet_days_required');
		if (check.field === 'same') return t('maintenance.rule_quiet_same_time');
		return t('maintenance.rule_quiet_time_invalid');
	}

	function toggleQuietDay(day: Weekday, on: boolean) {
		quiet.days = on ? [...quiet.days.filter((d) => d !== day), day] : quiet.days.filter((d) => d !== day);
		quietError = null;
	}

	const zoneOptions = $derived(timeZoneOptions(t('maintenance.rule_quiet_zone_server'), quiet.zone));
	const summaryOptions = $derived([
		{ value: 'send', label: t('maintenance.rule_quiet_summary_send') },
		{ value: 'drop', label: t('maintenance.rule_quiet_summary_drop') }
	]);
	const bypassOptions = $derived([
		...BYPASS_CHOICES.map((b) => ({ value: b, label: t(`maintenance.rule_quiet_bypass_${b || 'none'}`) })),
		...(quiet.bypass === 'info' ? [{ value: 'info', label: t('maintenance.rule_quiet_bypass_info') }] : [])
	]);

	/* ── Turning the rule off: a pause instead? ── */

	/** The rule was on when the sheet opened: unticking Enabled asks first */
	const wasOn = untrack(() => !!rule?.enabled);
	let askTurnOff = $state(false);
	/** The end of a pause picked instead of turning the rule off; saved after the rule */
	let pauseUntil = $state<number | null>(null);

	function enabledChanged() {
		if (form.values.enabled || !wasOn) return;
		// Stays on until the question is answered
		form.values.enabled = true;
		askTurnOff = true;
	}

	function answerTurnOff(answer: SnoozeAnswer) {
		askTurnOff = false;
		if (answer === 'off') {
			pauseUntil = null;
			form.values.enabled = false;
		} else {
			pauseUntil = answer.until_ms;
		}
	}

	/** "One device": the rule watches the device whose ID is typed; else every device */
	let oneDevice = $state(untrack(() => !!rule?.scope_device_id));

	/* ── Channels: loaded apart from the rule, saved after it ── */

	let channels = $state.raw<ChannelName[] | null>(null);
	let channelsError = $state('');
	/** The rule's channels as stored; null until known (a new rule has none) */
	let storedIds = $state.raw<string[] | null>(untrack(() => (rule ? null : [])));
	let pickedIds = $state<string[]>([]);
	/** The id of the rule this sheet made, so that a second Save updates it */
	let madeId = $state('');

	$effect(() => {
		const id = untrack(() => rule?.id);
		const ctrl = new AbortController();
		Promise.all([listChannels(ctrl.signal), id ? getRuleChannels(id, ctrl.signal) : Promise.resolve([])])
			.then(([list, ids]) => {
				channels = list;
				storedIds = ids;
				pickedIds = [...ids];
			})
			.catch((err: unknown) => {
				if (ctrl.signal.aborted) return;
				channelsError = `${t('channels.pick.load_failed')} ${err instanceof Error ? err.message : ''}`.trim();
			});
		return () => ctrl.abort();
	});

	const form = createForm({
		initial: untrack(() => ruleValues(rule)),
		validate: (v) => {
			const check = ruleBody(v);
			const errors: {
				name?: string;
				condition_value?: string;
				scope_device_id?: string;
				notify_emails?: string;
			} = {};
			if (!check.ok) {
				if (check.field === 'name') errors.name = t('automation.name_required');
				else if (check.field === 'notify_emails')
					errors.notify_emails = t('channels.rules.email_invalid', { address: check.address });
				else errors.condition_value = t('automation.threshold_required');
			}
			if (oneDevice && !v.scope_device_id.trim())
				errors.scope_device_id = tf(
					'automation.device_required',
					'Enter the device ID, or choose All devices.'
				);
			return Object.keys(errors).length ? errors : null;
		},
		submit: async (v) => {
			const check = ruleBody(oneDevice ? v : { ...v, scope_device_id: '' });
			if (!check.ok) throw new FormError(t('automation.threshold_required'), check.field);
			const quietCheck = quietBody(quiet);
			if (quiet.on && !quietCheck.ok) {
				quietError = { field: quietCheck.field, message: quietMessage(quietCheck) };
				throw new FormError(quietError.message);
			}
			const wantQuiet = quiet.on && quietCheck.ok ? quietCheck.body : null;
			let id = rule?.id || madeId;
			try {
				if (id) await updateRule(id, check.body);
				else id = madeId = await createRule(check.body);
			} catch (err) {
				throw new FormError(
					`${t('automation.rule_save_failed')} ${err instanceof Error ? err.message : ''}`.trim()
				);
			}
			// Channels only once known, and only when the pick changed
			if (storedIds && !sameIds(storedIds, pickedIds)) {
				try {
					if (!id) throw new Error('');
					storedIds = await setRuleChannels(id, [...pickedIds]);
				} catch (err) {
					onchanged?.();
					throw new FormError(
						`${t('channels.rules.channels_failed')} ${err instanceof Error ? err.message : ''}`.trim()
					);
				}
			}
			// Quiet hours only when they changed
			if (id && !sameQuiet(wantQuiet, storedQuiet)) {
				try {
					if (wantQuiet) await setQuietHours(id, wantQuiet);
					else await clearQuietHours(id);
					storedQuiet = wantQuiet;
				} catch (err) {
					onchanged?.();
					throw new FormError(
						`${t('maintenance.rule_quiet_failed')} ${err instanceof Error ? err.message : ''}`.trim()
					);
				}
			}
			if (pauseUntil !== null && id && form.values.enabled) {
				try {
					await pauseRule(id, { until_ms: pauseUntil });
					pauseUntil = null;
				} catch (err) {
					onchanged?.();
					throw new FormError(
						`${t('maintenance.rule_pause_failed')} ${err instanceof Error ? err.message : ''}`.trim()
					);
				}
			}
			toast.success(t('automation.rule_saved', { name: check.body.name }));
			onsaved();
		}
	});

	const custom = $derived(form.values.condition_type === 'custom');
	const checkedWhen = $derived(checkedWhenKey(form.values.condition_type));
	const unit = $derived(unitKey(form.values.condition_type));

	const conditionOptions = $derived(
		CONDITION_TYPES.map((c) => ({ value: c, label: labelFor(t, 'type', c) }))
	);
	const opOptions = $derived(OPERATORS.map((o) => ({ value: o, label: labelFor(t, 'op', o) })));
	const severityOptions = $derived(SEVERITIES.map((s) => ({ value: s, label: labelFor(t, 'severity', s) })));
	const scopeOptions = $derived([
		{ value: 'all', label: t('automation.scope_all') },
		{ value: 'one', label: tf('automation.scope_one', 'One device') }
	]);
</script>

<Sheet
	title={rule ? t('automation.edit_rule') : t('automation.create_rule')}
	subtitle={t('automation.rule_sheet_desc')}
	status={form.status.message}
	statusTone={form.status.state === 'error' ? 'error' : 'neutral'}
	class="rule-sheet"
	{onclose}
>
	<form id={form.id} onsubmit={form.onsubmit} novalidate>
		<Field label={t('automation.rule_name')} error={form.errors.name} width="host">
			{#snippet children(f)}
				<Input {...f} maxlength={100} required autocomplete="off" bind:value={form.values.name} />
			{/snippet}
		</Field>
		<Field label={t('automation.description')} hint={t('automation.description_hint')}>
			{#snippet children(f)}
				<Input {...f} maxlength={500} autocomplete="off" bind:value={form.values.description} />
			{/snippet}
		</Field>
		<FormSection title={t('automation.section_condition')}>
			<Field
				label={t('automation.condition_type')}
				hint={checkedWhen
					? tf(checkedWhen.key, checkedWhen.fallback)
					: tf(
							'automation.custom_not_checked',
							'A custom rule has no value the server can measure, so it raises no alerts by itself.'
						)}
				width="host"
			>
				{#snippet children(f)}
					<Select
						{...f}
						aria-controls={limitId}
						options={conditionOptions}
						bind:value={form.values.condition_type}
					/>
				{/snippet}
			</Field>
			<!-- A custom rule has no limit: comparison and threshold show for the other kinds only -->
			<ShowWhen id={limitId} when={!custom}>
				<Field label={t('automation.condition_op')} width="medium">
					{#snippet children(f)}<Select
							{...f}
							options={opOptions}
							bind:value={form.values.condition_op}
						/>{/snippet}
				</Field>
				<Field
					label={t('automation.condition_value')}
					hint={t('automation.threshold_hint')}
					error={form.errors.condition_value}
				>
					{#snippet children(f)}
						<span class="value-row">
							<Input
								{...f}
								describedby={[unit ? `${uid}-unit` : '', f.describedby].filter(Boolean).join(' ') ||
									undefined}
								type="number"
								step="any"
								width="short"
								bind:value={form.values.condition_value}
							/>
							{#if unit}<span class="unit" id="{uid}-unit">{t(unit)}</span>{/if}
						</span>
					{/snippet}
				</Field>
			</ShowWhen>
			<div class="scope">
				<p class="scope-label" id="{uid}-scope-label">{t('automation.scope_device')}</p>
				<ChoiceSegments
					id="{uid}-scope"
					labelledby="{uid}-scope-label"
					options={scopeOptions}
					value={oneDevice ? 'one' : 'all'}
					onchange={(v) => {
						oneDevice = v === 'one';
						if (!oneDevice) form.values.scope_device_id = '';
					}}
				/>
			</div>
			<ShowWhen id={deviceId} when={oneDevice}>
				<Field
					label={tf('automation.device_id', 'Device ID')}
					hint={tf('automation.device_id_hint', 'The ID shown in the device list.')}
					error={form.errors.scope_device_id}
					width="medium"
				>
					{#snippet children(f)}
						<Input
							{...f}
							class="mono"
							autocomplete="off"
							spellcheck={false}
							bind:value={form.values.scope_device_id}
						/>
					{/snippet}
				</Field>
			</ShowWhen>
		</FormSection>
		<FormSection title={t('automation.section_alert')}>
			<Field label={t('automation.severity')} hint={t('automation.severity_hint')} width="medium">
				{#snippet children(f)}<Select
						{...f}
						options={severityOptions}
						bind:value={form.values.severity}
					/>{/snippet}
			</Field>
			<Checkbox
				label={t('automation.enabled')}
				hint={pauseUntil !== null && form.values.enabled
					? t('maintenance.rule_pause_on_save', { time: formatDate(pauseUntil) })
					: t('automation.enabled_hint')}
				effect={t('automation.rule_effect')}
				bind:checked={form.values.enabled}
				onchange={enabledChanged}
			/>
		</FormSection>
		<FormSection title={t('channels.rules.section')}>
			<div class="field-with-link">
				<Field
					id="rule-notify-emails"
					label={t('channels.rules.emails')}
					hint={t('channels.rules.emails_hint')}
					error={form.errors.notify_emails}
					width="host"
				>
					{#snippet children(f)}
						<Textarea
							{...f}
							class="mono"
							rows={2}
							autocomplete="off"
							spellcheck={false}
							bind:value={form.values.notify_emails}
						/>
					{/snippet}
				</Field>
				<a class="form-hint" href={link('/settings?tab=email')}>{t('channels.rules.smtp_link')}</a>
			</div>
			<ChannelPicker
				{channels}
				error={channelsError}
				bind:value={pickedIds}
				label={t('channels.rules.channels')}
				hint={t('channels.rules.channels_hint')}
				testid="rule-channels"
			/>
		</FormSection>
		<FormSection title={t('maintenance.rule_quiet_title')}>
			<Checkbox
				label={t('maintenance.rule_quiet_on')}
				hint={t('maintenance.rule_quiet_on_hint')}
				aria-controls="{uid}-quiet"
				bind:checked={quiet.on}
				onchange={() => (quietError = null)}
			/>
			<ShowWhen id="{uid}-quiet" when={quiet.on}>
				<div class="quiet-days" role="group" aria-labelledby="{uid}-quiet-days">
					<span class="scope-label" id="{uid}-quiet-days">{t('maintenance.rule_quiet_days')}</span>
					<div class="day-row">
						{#each WEEKDAYS as day (day)}
							<Checkbox
								inline
								label={t(`days.${day}`)}
								checked={quiet.days.includes(day)}
								onchange={(e) => toggleQuietDay(day, (e.currentTarget as HTMLInputElement).checked)}
							/>
						{/each}
					</div>
					{#if quietError?.field === 'days'}<p class="quiet-error" role="alert">{quietError.message}</p>{/if}
				</div>
				<div class="quiet-times">
					<Field
						label={t('maintenance.rule_quiet_from')}
						error={quietError?.field === 'start' ? quietError.message : undefined}
					>
						{#snippet children(f)}
							<Input {...f} type="time" bind:value={quiet.start} oninput={() => (quietError = null)} />
						{/snippet}
					</Field>
					<Field
						label={t('maintenance.rule_quiet_to')}
						hint={t('maintenance.rule_quiet_to_hint')}
						error={quietError?.field === 'end' || quietError?.field === 'same'
							? quietError.message
							: undefined}
					>
						{#snippet children(f)}
							<Input {...f} type="time" bind:value={quiet.end} oninput={() => (quietError = null)} />
						{/snippet}
					</Field>
				</div>
				<Field label={t('maintenance.rule_quiet_zone')} width="host">
					{#snippet children(f)}<Select {...f} options={zoneOptions} bind:value={quiet.zone} />{/snippet}
				</Field>
				<div class="scope">
					<p class="scope-label" id="{uid}-quiet-summary">{t('maintenance.rule_quiet_summary_label')}</p>
					<ChoiceSegments
						id="{uid}-quiet-summary-choice"
						labelledby="{uid}-quiet-summary"
						options={summaryOptions}
						value={quiet.summary}
						onchange={(v) => (quiet.summary = v === 'drop' ? 'drop' : 'send')}
					/>
				</div>
				<Field label={t('maintenance.rule_quiet_bypass')} width="medium">
					{#snippet children(f)}<Select {...f} options={bypassOptions} bind:value={quiet.bypass} />{/snippet}
				</Field>
			</ShowWhen>
		</FormSection>
	</form>
	{#snippet footer()}
		<Button class="sheet-footer-start" onclick={onclose}>{t('actions.cancel')}</Button>
		<Button variant="primary" type="submit" form={form.id} busy={form.busy}
			>{rule ? t('actions.save') : t('automation.create_rule')}</Button
		>
	{/snippet}
</Sheet>

{#if askTurnOff}
	<SnoozeDialog
		question={snoozeQuestion('turn_off', t, { rule: form.values.name || rule?.name || '' })}
		onanswer={answerTurnOff}
		onclose={() => (askTurnOff = false)}
	/>
{/if}

<style>
	/* Addresses, IDs, lists and JSON in the monospace font */
	form :global(.form-input.mono) {
		font-family: var(--mono);
	}
	.value-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.unit {
		color: var(--text-muted);
	}
	.field-with-link {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.field-with-link :global(.form-group) {
		margin-bottom: 0;
	}
	.form-hint {
		font-size: var(--text-sm);
		align-self: flex-start;
	}
	.scope {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		margin: 0;
	}
	.scope-label {
		margin: 0;
		font-weight: 600;
	}
	.quiet-days {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.day-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0 var(--space-4);
	}
	.quiet-error {
		margin: 0;
		color: var(--danger);
		font-size: var(--text-sm);
	}
	.quiet-times {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-4);
	}
	.quiet-times > :global(.form-group) {
		margin: 0;
	}
</style>
