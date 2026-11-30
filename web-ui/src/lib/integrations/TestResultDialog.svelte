<!--
  What the test button of a webhook or channel got back: the delivery's
  state, the receiver's HTTP status, the error and the start of its
  answer (DeliveryFacts). Delivery log opens that target's log.
-->
<script lang="ts">
	import type { Delivery } from '#lib/api/integrations.ts';
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import DeliveryFacts from './DeliveryFacts.svelte';

	let {
		name,
		delivery,
		onclose,
		onlog
	}: { name: string; delivery: Delivery; onclose: () => void; onlog: () => void } = $props();
</script>

<Dialog
	title={tf('webhooks.test_title', 'Test of {name}', { name })}
	size="large"
	class="integration-test-result"
	{onclose}
>
	<DeliveryFacts {delivery} />
	{#snippet footer()}
		<Button class="act-log" onclick={onlog}>{tf('webhooks.deliveries', 'Delivery log')}</Button>
		<Button variant="primary" onclick={onclose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>
