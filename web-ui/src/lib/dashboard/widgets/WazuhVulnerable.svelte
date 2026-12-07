<script lang="ts">
	import { getMostVulnerable } from '#lib/api/wazuh-state.ts';
	import { openDeviceAt } from '#lib/devices/panel.svelte.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import States from '#lib/ui/States.svelte';
	import type { WidgetProps } from './types.ts';

	let { widget }: WidgetProps = $props();
	const uid = $props.id();

	let devices = $state.raw<Awaited<ReturnType<typeof getMostVulnerable>>['devices']>();
	let failed = $state(false);
	let retry = $state(0);
	$effect(() => {
		void retry;
		const request = new AbortController();
		failed = false;
		void getMostVulnerable(request.signal).then(
			(answer) => {
				if (!request.signal.aborted) devices = answer.devices;
			},
			() => {
				if (!request.signal.aborted) failed = true;
			}
		);
		return () => request.abort();
	});
</script>

<section class="section" aria-labelledby={uid}>
	<div class="section-head"><h2 id={uid}>{widget.title || t('wazuh_state.widget')}</h2></div>
	{#if failed}
		<States kind="error" message={t('errors.server_error')} onretry={() => retry++} />
	{:else if !devices}
		<States kind="loading" />
	{:else if !devices.length}
		<States message={t('wazuh_state.widget_empty')} />
	{:else}
		<ul>
			{#each devices as device (device.device_id)}
				<li>
					<Button
						variant="ghost"
						size="sm"
						title={device.device_name || device.device_id}
						onclick={(e) => openDeviceAt(device.device_id, 'security', { opener: e.currentTarget })}
						>{device.device_name || device.device_id}</Button
					>
					<dl>
						<div>
							<dt>{t('wazuh_state.critical')}</dt>
							<dd>{formatNumber(device.critical)}</dd>
						</div>
						<div>
							<dt>{t('wazuh_state.high')}</dt>
							<dd>{formatNumber(device.high)}</dd>
						</div>
						{#if device.worst_cve}
							<div>
								<dt>{t('wazuh_state.worst')}</dt>
								<dd title={device.worst_cve.id}>
									{device.worst_cve.id} · {formatNumber(device.worst_cve.score)}
								</dd>
							</div>
						{/if}
					</dl>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	ul,
	li {
		display: grid;
		min-width: 0;
		gap: var(--space-2);
		overflow-wrap: anywhere;
	}
	ul {
		list-style: none;
		padding: 0;
		margin: 0;
	}
	li {
		justify-items: start;
		border-block-start: 1px solid var(--border);
		padding-block-start: var(--space-2);
	}
	li :global(button) {
		white-space: normal;
		text-align: start;
		overflow-wrap: anywhere;
	}
	dl {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-4);
	}
	dl,
	dd {
		margin: 0;
	}
	dt {
		color: var(--text-secondary);
	}
</style>
