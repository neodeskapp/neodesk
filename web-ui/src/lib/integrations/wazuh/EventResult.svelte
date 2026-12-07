<script lang="ts">
	import type { EventStatus } from '#lib/api/wazuh.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Status from '#lib/ui/Status.svelte';
	import { packSectionID } from './pack.ts';
	import { eventState, loopbackDetail, loopbackTone } from './results.ts';

	let { target, compact = false }: { target: EventStatus; compact?: boolean } = $props();
	const result = $derived(target.last_loopback);
	const detail = $derived(loopbackDetail(target));
	const tone = $derived(
		target.state === 'disabled'
			? 'neutral'
			: target.reason
				? 'danger'
				: result
					? loopbackTone[result.state]
					: target.state === 'checking_version'
						? 'waiting'
						: 'neutral'
	);
</script>

{#if compact}
	{#if target.enabled && target.state !== 'disabled'}
		<span class="mode">{t('wazuh.events_on', { mode: t(`wazuh.mode_${target.mode}`) })}</span>
	{/if}
	{#if result || target.reason || target.state === 'checking_version'}
		<Status
			{tone}
			label={t(eventState(target), {
				delay: formatNumber(result?.delay_seconds ?? 0, { maximumFractionDigits: 1 })
			})}
		/>
	{/if}
	{#if result && target.state !== 'disabled' && result.state !== 'found' && result.state !== 'pending'}
		<span class="mode">{t(`wazuh.loopback_stage_${result.stage}`)}</span>
	{/if}
{:else if result}
	<div class="result">
		<Status
			tone={loopbackTone[result.state]}
			label={t(`wazuh.loopback_${result.state}`, {
				delay: formatNumber(result.delay_seconds, { maximumFractionDigits: 1 })
			})}
		/>
		<p><strong>{t(`wazuh.loopback_stage_${result.stage}`)}</strong></p>
		{#each detail as key (key)}<p>{t(key)}</p>{/each}
		{#if result.state === 'not_found'}<p>
				<a
					href="#{packSectionID}"
					onclick={(event) => {
						event.preventDefault();
						const section = document.getElementById(packSectionID);
						if (!section) return;
						section.tabIndex = -1;
						section.focus({ preventScroll: true });
						section.scrollIntoView({ block: 'start' });
					}}>{t('wazuh_pack.loopback_link')}</a
				>
			</p>{/if}
	</div>
{/if}

<style>
	.mode {
		display: block;
	}
	.result {
		overflow-wrap: anywhere;
	}
	p {
		margin: var(--space-1) 0 0;
	}
</style>
