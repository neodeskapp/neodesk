<!--
  Response: what a person may do to contain a device (docs/device-response.md):
  end its sessions, lock it, message its user, block new sessions, isolate it
  from the network. The block and the isolation show as a state with who set
  them and when; each action asks first and says what it does. The server
  checks every action's permission again, as the signed-in account.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { formatDateTime } from '#lib/i18n/format.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import { confirm, confirmChecked } from '#lib/ui/dialogs.svelte.ts';
	import { toast } from '#lib/ui/toasts.svelte.ts';
	import Icon from '#lib/ui/Icon.svelte';
	import Button from '#lib/ui/Button.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Select from '#lib/ui/Select.svelte';
	import Textarea from '#lib/ui/Textarea.svelte';
	import { ApiError } from '#lib/api/client.ts';
	import * as responseApi from '#lib/api/response.ts';
	import type { ResponseInput, ResponseView } from '#lib/api/response.ts';
	import { deviceLabel } from '../model.ts';
	import type { PanelDevice } from '../panel-logic.ts';
	import PanelSection from './PanelSection.svelte';

	interface Props {
		device: PanelDevice;
	}

	let { device }: Props = $props();

	let view = $state<ResponseView | null>(null);
	let busy = $state(false);
	let messageOpen = $state(false);
	let title = $state('');
	let text = $state('');
	let hours = $state(0);

	const FOUND_ON_DEVICE = 'unknown (found on the device)';
	const mayRespond = $derived(can('device.respond'));
	const mayIsolate = $derived(can('device.isolate'));
	const label = $derived(deviceLabel(device));

	async function load() {
		try {
			view = await responseApi.getResponse(device.id);
		} catch {
			view = null;
		}
	}

	onMount(load);

	function who(by: string): string {
		return by === FOUND_ON_DEVICE || by === '' ? t('device_response.found_on_device') : by;
	}

	function when(at: string | null): string {
		return at ? formatDateTime(at) : '';
	}

	function failed(err: unknown) {
		const code = err instanceof ApiError ? err.code : null;
		if (code === 'capability_missing') toast.error(t('device_response.needs_client'));
		else if (code === 'server_address_unknown') toast.error(t('device_response.error_address'));
		else toast.error(t('device_response.error_failed'));
	}

	async function send(input: ResponseInput) {
		busy = true;
		try {
			await responseApi.takeResponse(device.id, input);
			toast.success(t('device_response.sent'));
			messageOpen = false;
			title = '';
			text = '';
		} catch (err) {
			failed(err);
		} finally {
			busy = false;
			await load();
		}
	}

	async function endSessions() {
		const ok = await confirm({
			title: t('device_response.confirm_end_title', { device: label }),
			message: t('device_response.confirm_end_message'),
			confirmLabel: t('device_response.end_sessions'),
			danger: true
		});
		if (ok) await send({ action: 'end_sessions' });
	}

	async function lock() {
		const ok = await confirm({
			title: t('device_response.confirm_lock_title', { device: label }),
			message: t('device_response.confirm_lock_message'),
			confirmLabel: t('device_response.lock')
		});
		if (ok) await send({ action: 'lock_screen' });
	}

	async function block() {
		const ok = await confirm({
			title: t('device_response.confirm_block_title', { device: label }),
			message:
				t('device_response.confirm_block_message') +
				(view?.capabilities.block_sessions === 'server_only'
					? '\n\n' + t('device_response.block_server_only')
					: ''),
			confirmLabel: t('device_response.block'),
			danger: true
		});
		if (ok) await send({ action: 'block_sessions' });
	}

	async function allow() {
		const ok = await confirm({
			title: t('device_response.confirm_allow_title', { device: label }),
			confirmLabel: t('device_response.allow')
		});
		if (ok) await send({ action: 'allow_sessions' });
	}

	async function isolate() {
		if (!view) return;
		const list = view.allow
			.map((e) => e.host + ' (' + e.ports.map((p) => p.port + '/' + p.proto).join(', ') + ')')
			.join('\n');
		const reasons = view.protected.map((r) => t('device_response.reason_' + r)).join(', ');
		const answer = await confirmChecked({
			title: t('device_response.confirm_isolate_title', { device: label }),
			message: t('device_response.confirm_isolate_message', { list, minutes: view.rollback_minutes }),
			confirmLabel: t('device_response.isolate'),
			danger: true,
			check: view.protected.length
				? { label: t('device_response.confirm_isolate_override', { reasons }) }
				: undefined
		});
		if (!answer.confirmed) return;
		if (view.protected.length && !answer.checked) return;
		await send({
			action: 'isolate',
			duration_minutes: hours ? hours * 60 : undefined,
			override_protected: view.protected.length ? true : undefined
		});
	}

	async function release() {
		const ok = await confirm({
			title: t('device_response.confirm_release_title', { device: label }),
			confirmLabel: t('device_response.release')
		});
		if (ok) await send({ action: 'release' });
	}

	async function withdraw(actionId: string) {
		busy = true;
		try {
			await responseApi.cancelResponse(device.id, actionId);
		} catch (err) {
			failed(err);
		} finally {
			busy = false;
			await load();
		}
	}

	function statusText(status: string): string {
		switch (status) {
			case 'pending':
			case 'running':
				return t('device_response.status_open');
			case 'done':
				return t('device_response.status_done');
			case 'refused':
				return t('device_response.status_refused');
			case 'failed':
				return t('device_response.status_failed');
			default:
				return t('device_response.status_not_carried');
		}
	}

	const ACTION_KEYS: Record<string, string> = {
		end_sessions: 'device_response.end_sessions',
		lock_screen: 'device_response.lock',
		message: 'device_response.message',
		block_sessions: 'device_response.block',
		allow_sessions: 'device_response.allow',
		isolate: 'device_response.isolate',
		release: 'device_response.release'
	};

	function actionLabel(action: string): string {
		const key = ACTION_KEYS[action];
		return key ? t(key) : action;
	}

	const durations = $derived([
		{ value: 0, label: t('device_response.duration_never') },
		...[4, 8, 24].map((h) => ({ value: h, label: t('device_response.duration_hours', { hours: h }) }))
	]);

	const st = $derived(view?.state);
	const caps = $derived(view?.capabilities);
	const recent = $derived((view?.actions ?? []).slice(0, 5));
</script>

{#if view && st && caps}
	<PanelSection title={t('device_response.title')}>
		{#if st.blocked}
			<p class="rs-state is-warn" data-state="blocked">
				<Icon name="block" />
				{t('device_response.blocked', { by: who(st.blocked_by), time: when(st.blocked_since) })}
			</p>
			{#if st.block_on_device === 'server_only'}
				<p class="rs-note">{t('device_response.block_server_only')}</p>
			{:else if st.block_on_device === 'no'}
				<p class="rs-note">{t('device_response.block_not_on_device')}</p>
			{/if}
		{/if}
		{#if st.isolation === 'isolated'}
			<p class="rs-state is-danger" data-state="isolated">
				<Icon name="link_off" />
				{t('device_response.isolated', { by: who(st.isolated_by), time: when(st.isolated_since) })}
			</p>
		{:else if st.isolation === 'pending'}
			<p class="rs-state is-warn" data-state="isolation-pending">
				<Icon name="hourglass_empty" />
				{t('device_response.isolation_pending')}
			</p>
		{:else if st.isolation === 'may_have_rolled_back'}
			<p class="rs-state is-warn" data-state="rolled-back">
				<Icon name="undo" />
				{t('device_response.isolation_rolled_back', { minutes: view.rollback_minutes })}
			</p>
		{/if}
		{#if st.isolated && st.isolated_until}
			<p class="rs-note">{t('device_response.isolated_until', { time: when(st.isolated_until) })}</p>
		{/if}

		<div class="rs-actions">
			{#if mayRespond}
				<Button size="sm" disabled={busy} onclick={endSessions}>
					{t('device_response.end_sessions')}
				</Button>
				<Button
					size="sm"
					disabled={busy || !caps.lock_screen}
					title={caps.lock_screen ? undefined : t('device_response.needs_client')}
					onclick={lock}>{t('device_response.lock')}</Button
				>
				<Button
					size="sm"
					disabled={busy || !caps.message}
					title={caps.message ? undefined : t('device_response.needs_client')}
					onclick={() => (messageOpen = !messageOpen)}>{t('device_response.message')}</Button
				>
				{#if st.blocked}
					<Button size="sm" disabled={busy} onclick={allow}>{t('device_response.allow')}</Button>
				{:else}
					<Button size="sm" disabled={busy} onclick={block}>{t('device_response.block')}</Button>
				{/if}
			{/if}
			{#if mayIsolate}
				{#if st.isolated}
					<Button size="sm" disabled={busy} onclick={release}>{t('device_response.release')}</Button>
				{:else}
					<Button
						size="sm"
						variant="danger"
						disabled={busy || !caps.isolate}
						title={caps.isolate ? undefined : t('device_response.needs_client')}
						onclick={isolate}>{t('device_response.isolate')}</Button
					>
					{#if caps.isolate}
						<label class="rs-duration">
							{t('device_response.duration')}
							<Select small options={durations} bind:value={hours} />
						</label>
					{/if}
				{/if}
			{/if}
		</div>
		{#if (mayRespond && (!caps.lock_screen || !caps.message)) || (mayIsolate && !caps.isolate)}
			<p class="rs-note">{t('device_response.needs_client')}</p>
		{/if}

		{#if messageOpen}
			<form
				class="rs-message"
				onsubmit={(e) => {
					e.preventDefault();
					void send({ action: 'message', title: title.trim(), text: text.trim() });
				}}
			>
				<label>
					{t('device_response.message_title')}
					<Input maxlength={80} required bind:value={title} />
				</label>
				<label>
					{t('device_response.message_text')}
					<Textarea maxlength={2000} rows={4} required bind:value={text} />
				</label>
				<Button size="sm" variant="primary" type="submit" disabled={busy || !title.trim() || !text.trim()}>
					{t('device_response.message')}
				</Button>
			</form>
		{/if}

		{#if recent.length}
			<h4 class="rs-recent-title">{t('device_response.recent')}</h4>
			<ul class="rs-recent">
				{#each recent as a (a.action_id)}
					<li>
						<span>{actionLabel(a.action)}</span>
						<span class="rs-status">{statusText(a.status)}</span>
						<span class="rs-time">{when(a.finished_at || a.requested_at)}</span>
						{#if (a.status === 'pending' || a.status === 'running') && a.revision === 0 && mayRespond}
							<Button size="sm" variant="ghost" disabled={busy} onclick={() => withdraw(a.action_id)}>
								{t('device_response.withdraw')}
							</Button>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</PanelSection>
{/if}

<style>
	.rs-state {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		margin: 0 0 0.25rem;
		font-weight: 600;
	}
	.rs-state.is-warn {
		color: var(--warning-text, var(--text));
	}
	.rs-state.is-danger {
		color: var(--danger-text, var(--text));
	}
	.rs-note {
		margin: 0 0 0.5rem;
		color: var(--text-muted);
		font-size: 0.875rem;
	}
	.rs-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		align-items: center;
		margin: 0.5rem 0;
	}
	.rs-duration {
		display: flex;
		align-items: center;
		gap: 0.25rem;
		font-size: 0.875rem;
	}
	.rs-message {
		display: grid;
		gap: 0.5rem;
		margin: 0.5rem 0;
	}
	.rs-message label {
		display: grid;
		gap: 0.25rem;
	}
	.rs-recent-title {
		margin: 0.75rem 0 0.25rem;
		font-size: 0.875rem;
	}
	.rs-recent {
		list-style: none;
		padding: 0;
		margin: 0;
		display: grid;
		gap: 0.25rem;
	}
	.rs-recent li {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		align-items: center;
		font-size: 0.875rem;
	}
	.rs-status,
	.rs-time {
		color: var(--text-muted);
	}
</style>
