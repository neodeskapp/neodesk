<script lang="ts">
	import { listDeliveries, type SyslogTarget } from '#lib/api/forwarding.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import ForwardedDeliveryLog from '#lib/integrations/ForwardedDeliveryLog.svelte';
	import Button from '#lib/ui/Button.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import { ICONS } from '#lib/util/display.ts';

	let { target, onclose }: { target: SyslogTarget; onclose: () => void } = $props();
	let log = $state<ForwardedDeliveryLog>();
	let loading = $state(false);
</script>

<Sheet
	wide
	title={t('auditforward.deliveries_title', { name: target.name })}
	subtitle={t('auditforward.deliveries_desc', { address: target.url })}
	{onclose}
>
	<ForwardedDeliveryLog
		name={target.name}
		loadDeliveries={(signal) => listDeliveries(target.id, 50, signal)}
		bind:this={log}
		bind:loading
	/>
	{#snippet footer()}
		<Button icon={ICONS.refresh} busy={loading} onclick={() => void log?.load()}
			>{t('actions.refresh')}</Button
		>
		<Button onclick={onclose}>{t('actions.close')}</Button>
	{/snippet}
</Sheet>
