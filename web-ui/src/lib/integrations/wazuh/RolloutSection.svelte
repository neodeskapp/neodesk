<!--
  A connection's agent rollout: which devices NeoDesk keeps a Wazuh agent
  on, the version, the Wazuh groups, whether deleting a device removes its
  agent; the state with the devices counted by state, why it stopped with
  Resume, and a dry run of the next run. Reading needs server.config like
  the page; changing it and resuming also org.manage_devices.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import { listDeviceGroups, type DeviceGroup } from '#lib/api/devices.ts';
	import {
		getRollout,
		resumeRollout,
		rolloutDryRun,
		rolloutStates,
		updateRollout,
		type ConnectionDetail,
		type OrganizationScope,
		type Rollout,
		type RolloutInput,
		type RolloutPlan
	} from '#lib/api/wazuh.ts';
	import { formatDateTime, formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { link } from '#lib/nav.ts';
	import { can, canWrite } from '#lib/state/session.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import { confirm } from '#lib/ui/dialogs.svelte.ts';
	import Field from '#lib/ui/Field.svelte';
	import FormSection from '#lib/ui/FormSection.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Select from '#lib/ui/Select.svelte';
	import States from '#lib/ui/States.svelte';
	import Switch from '#lib/ui/Switch.svelte';
	import { rolloutBody, rolloutForm, type RolloutForm } from './rollout.ts';

	let { connection, organizations }: { connection: ConnectionDetail; organizations: OrganizationScope[] } =
		$props();

	let rollout = $state.raw<Rollout>();
	let groups = $state.raw<DeviceGroup[]>([]);
	let plan = $state.raw<RolloutPlan>();
	let loadError = $state('');
	let error = $state('');
	let busy = $state(false);
	let planning = $state(false);
	/** The form: the rollout as saved, changed by the person */
	let form = $state<RolloutForm>({
		scope: 'all',
		org: '',
		group: 0,
		version: '',
		orgGroups: false,
		groups: '',
		removeOnDelete: false,
		address: '',
		port: ''
	});
	const canChange = $derived(canWrite('server.config') && can('org.manage_devices') && !connection.orphaned);
	const orgConnection = $derived(connection.scope === 'organization');

	function fill(r: Rollout) {
		rollout = r;
		form = rolloutForm(r);
	}

	async function load() {
		loadError = '';
		try {
			fill(await getRollout(connection.id));
		} catch (err) {
			loadError = err instanceof Error ? err.message : t('errors.server_error');
		}
		try {
			groups = await listDeviceGroups();
		} catch {
			groups = [];
		}
	}
	$effect(() => {
		void connection.id;
		untrack(() => void load());
	});

	const input = (): RolloutInput => rolloutBody(form, connection);

	async function save(body: RolloutInput) {
		busy = true;
		error = '';
		try {
			fill(await updateRollout(connection.id, body));
			plan = undefined;
		} catch (err) {
			error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}

	async function switchOn() {
		const ok = await confirm({
			title: t('wazuh_rollout.confirm_on_title'),
			message: t('wazuh_rollout.confirm_on'),
			confirmLabel: t('wazuh_rollout.switch_on')
		});
		if (ok) await save({ ...input(), enabled: true });
	}

	async function resume() {
		busy = true;
		error = '';
		try {
			fill(await resumeRollout(connection.id));
		} catch (err) {
			error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			busy = false;
		}
	}

	async function dryRun() {
		planning = true;
		error = '';
		try {
			plan = await rolloutDryRun(connection.id);
		} catch (err) {
			error = err instanceof Error ? err.message : t('errors.server_error');
		} finally {
			planning = false;
		}
	}

	const scopeOptions = $derived([
		{
			value: 'all' as const,
			label: t(orgConnection ? 'wazuh_rollout.scope_org_all' : 'wazuh_rollout.scope_all')
		},
		...(orgConnection
			? []
			: [{ value: 'organization' as const, label: t('wazuh_rollout.scope_organization') }]),
		{ value: 'group' as const, label: t('wazuh_rollout.scope_group') }
	]);
	const counted = $derived(rolloutStates.filter((state) => (rollout?.counts[state] ?? 0) > 0));
	const devicesHref = (state: string) => link(`/devices?wazuhRollout=${encodeURIComponent(state)}`);
</script>

<FormSection title={t('wazuh_rollout.title')} id="wazuh-rollout">
	{#if loadError}
		<States kind="error" message={loadError} onretry={load} />
	{:else if !rollout}
		<States kind="loading" />
	{:else}
		<p class="state" role="status">
			{t(`wazuh_rollout.rollout_${rollout.state}`)}
			{#if rollout.state !== 'off' && rollout.last_run_at}
				<span class="note">{t('wazuh_rollout.last_run', { time: formatDateTime(rollout.last_run_at) })}</span>
			{/if}
		</p>
		{#if rollout.last_error && rollout.state === 'running'}
			<Notice tone="warning" message={t(`wazuh_rollout.error_${rollout.last_error}`)} />
		{/if}
		{#if rollout.stop}
			<Notice
				tone="danger"
				message={t('wazuh_rollout.stopped_because', {
					failed: formatNumber(rollout.stop.failed_count),
					finished: formatNumber(rollout.stop.finished_count),
					code: rollout.stop.code
				})}
			/>
			{#if canChange}
				<div class="buttons">
					<Button variant="primary" onclick={resume} {busy}>{t('wazuh_rollout.resume')}</Button>
				</div>
			{/if}
		{/if}
		{#if counted.length}
			<ul class="counts">
				{#each counted as state (state)}
					<li>
						<a href={devicesHref(state)}
							>{t('wazuh_rollout.count', {
								state: t(`wazuh_rollout.state_${state}`),
								count: formatNumber(rollout.counts[state] ?? 0)
							})}</a
						>
					</li>
				{/each}
			</ul>
		{/if}

		<form
			onsubmit={(event) => {
				event.preventDefault();
				void save(input());
			}}
		>
			<Field label={t('wazuh_rollout.scope')} width="host">
				{#snippet children(f)}<Select
						{...f}
						options={scopeOptions}
						bind:value={form.scope}
						disabled={!canChange}
					/>{/snippet}
			</Field>
			{#if form.scope === 'organization' && !orgConnection}
				<Field label={t('wazuh_rollout.organization')} width="host">
					{#snippet children(f)}<Select
							{...f}
							options={organizations.map((org) => ({ value: org.id, label: org.name }))}
							bind:value={form.org}
							disabled={!canChange}
						/>{/snippet}
				</Field>
			{/if}
			{#if form.scope === 'group'}
				<Field label={t('wazuh_rollout.device_group')} width="host">
					{#snippet children(f)}<Select
							{...f}
							options={groups.flatMap((g) =>
								g.id === undefined ? [] : [{ value: Number(g.id), label: g.name ?? String(g.id) }]
							)}
							bind:value={form.group}
							disabled={!canChange}
						/>{/snippet}
				</Field>
			{/if}
			<Field label={t('wazuh_rollout.version')} hint={t('wazuh_rollout.version_hint')} width="short">
				{#snippet children(f)}<Input
						{...f}
						bind:value={form.version}
						placeholder={connection.version || '4.14.11'}
						disabled={!canChange}
					/>{/snippet}
			</Field>
			<Field label={t('wazuh_rollout.groups')} hint={t('wazuh_rollout.groups_hint')} width="host">
				{#snippet children(f)}<Input {...f} bind:value={form.groups} disabled={!canChange} />{/snippet}
			</Field>
			<Switch label={t('wazuh_rollout.org_groups')} bind:checked={form.orgGroups} disabled={!canChange} />
			<Switch
				label={t('wazuh_rollout.remove_on_delete')}
				bind:checked={form.removeOnDelete}
				disabled={!canChange}
			/>
			<Field
				label={t('wazuh_rollout.manager_address')}
				hint={t('wazuh_rollout.manager_address_hint')}
				width="host"
			>
				{#snippet children(f)}<Input {...f} bind:value={form.address} disabled={!canChange} />{/snippet}
			</Field>
			<Field label={t('wazuh_rollout.manager_port')} width="short">
				{#snippet children(f)}<Input
						{...f}
						type="number"
						bind:value={form.port}
						placeholder="1514"
						disabled={!canChange}
					/>{/snippet}
			</Field>
			{#if canChange}
				<div class="buttons">
					{#if rollout.state === 'off'}
						<Button variant="primary" onclick={switchOn} {busy}>{t('wazuh_rollout.switch_on')}</Button>
						<Button type="submit" {busy}>{t('actions.save')}</Button>
					{:else}
						<Button type="submit" variant="primary" {busy}>{t('actions.save')}</Button>
						<Button onclick={() => save({ enabled: false })} {busy}>{t('wazuh_rollout.switch_off')}</Button>
					{/if}
					<Button onclick={dryRun} busy={planning}>{t('wazuh_rollout.dry_run')}</Button>
				</div>
			{:else}
				<div class="buttons">
					<Button onclick={dryRun} busy={planning}>{t('wazuh_rollout.dry_run')}</Button>
				</div>
			{/if}
		</form>
		{#if error}<Notice tone="danger" message={error} />{/if}
		{#if plan}
			<div class="plan" role="status">
				{#if plan.error}
					<p>{t(`wazuh_rollout.error_${plan.error}`)}</p>
				{:else}
					<p>{t('wazuh_rollout.plan_queue', { count: formatNumber(plan.queue.length) })}</p>
					<p>{t('wazuh_rollout.plan_waiting', { count: formatNumber(plan.waiting.length) })}</p>
					{#if plan.queue.length}
						<ul>
							{#each plan.queue.slice(0, 20) as job (job.device_id)}
								<li>{job.device_name || job.device_id}: {t(`wazuh_rollout.job_${job.action}`)}</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
		{/if}
	{/if}
</FormSection>

<style>
	form,
	.plan {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	p,
	ul {
		margin: 0;
	}
	.note {
		display: block;
		color: var(--text-secondary);
	}
	.counts {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-4);
		padding: 0;
		list-style: none;
	}
	.buttons {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
</style>
