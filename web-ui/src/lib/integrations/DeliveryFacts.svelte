<!--
  One delivery of an integration as facts: its state, the event, the
  attempts, the receiver's HTTP status, when and how long, the error, and
  the start of the receiver's answer. The test dialog and the delivery
  log show it.
-->
<script lang="ts">
	import { formatBytes } from '#lib/i18n/format.ts';
	import { LIMITS } from '#lib/limits.ts';
	import type { Delivery } from '#lib/api/integrations.ts';
	import { formatNumber } from '#lib/i18n/format.ts';
	import { tf } from '#lib/i18n/i18n.svelte.ts';
	import CodeBlock from '#lib/ui/CodeBlock.svelte';
	import Facts from '#lib/ui/Facts.svelte';
	import Status from '#lib/ui/Status.svelte';
	import Time from '#lib/ui/Time.svelte';
	import { deliveryStatusLabel, eventLabel } from './words.ts';
	import { deliveryTone, durationText } from './webhooks.ts';

	let { delivery }: { delivery: Delivery } = $props();
</script>

{#snippet statusValue()}<Status
		tone={deliveryTone(delivery.status)}
		label={deliveryStatusLabel(delivery.status)}
	/>{/snippet}
{#snippet whenValue()}<Time value={delivery.updated_at || delivery.created_at} />{/snippet}
{#snippet nextValue()}<Time value={delivery.next_attempt_at} />{/snippet}

<Facts
	label={tf('webhooks.delivery', 'Delivery')}
	items={[
		{ label: tf('webhooks.delivery_status', 'Status'), value: statusValue },
		{
			label: tf('webhooks.delivery_event', 'Event'),
			value: `${eventLabel(delivery.event_type)} (${delivery.event_type})`
		},
		{ label: tf('webhooks.delivery_attempts', 'Attempts'), value: formatNumber(delivery.attempts) },
		{
			label: tf('webhooks.delivery_http', 'HTTP status'),
			value: delivery.last_status ? String(delivery.last_status) : '',
			empty: tf('webhooks.delivery_no_answer', 'No answer')
		},
		{ label: tf('webhooks.delivery_when', 'Last attempt'), value: whenValue },
		...(delivery.status === 'pending' && delivery.next_attempt_at
			? [{ label: tf('webhooks.delivery_next', 'Next attempt'), value: nextValue }]
			: []),
		{
			label: tf('webhooks.delivery_duration', 'Duration'),
			value: delivery.attempts ? durationText(delivery.duration_ms, formatNumber) : ''
		},
		...(delivery.last_error
			? [{ label: tf('webhooks.delivery_error', 'Error'), value: delivery.last_error }]
			: [])
	]}
/>
{#if delivery.response_excerpt}
	<CodeBlock
		title={tf('webhooks.delivery_response', 'Answer (first {size})', {
			size: formatBytes(LIMITS.webhookExcerptBytes)
		})}
		code={delivery.response_excerpt}
	/>
{/if}
