<!--
  A webhook's signing secret, shown this once: after Add (fresh) and after
  New secret. The receiver checks X-NeoDesk-Signature with it; the docs
  say how.
-->
<script lang="ts">
	import { t, tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Dialog from '#lib/ui/Dialog.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import ValueField from '#lib/ui/ValueField.svelte';
	import { DOCS_URL } from '#lib/util/links.ts';

	let {
		name,
		secret,
		fresh,
		onclose
	}: { name: string; secret: string; fresh: boolean; onclose: () => void } = $props();

	const label = $derived(tf('webhooks.secret_label', 'Signing secret of {name}', { name }));
</script>

<Dialog
	title={fresh
		? tf('webhooks.secret_title_new', 'Webhook added: copy its signing secret')
		: tf('webhooks.secret_title_rotated', 'New signing secret')}
	size="large"
	class="webhook-secret"
	{onclose}
>
	<Notice
		tone="warning"
		message={tf(
			'webhooks.secret_once',
			'This is the only time the secret is shown. Copy it now and give it to the receiving system.'
		)}
	/>
	<dl class="facts shown">
		<dt>{label}</dt>
		<dd><ValueField value={secret} {label} /></dd>
	</dl>
	<p class="next">
		{tf(
			'webhooks.secret_use',
			'Every delivery carries X-NeoDesk-Signature: sha256= and the HMAC-SHA256 of the timestamp, a dot and the body, made with this secret.'
		)}
		<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
		<a
			href={`${DOCS_URL}/console/settings/webhooks#check-the-signature`}
			target="_blank"
			rel="noopener noreferrer">{tf('webhooks.secret_docs', 'How to check the signature')}</a
		>
	</p>
	{#snippet footer()}
		<Button variant="primary" onclick={onclose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<style>
	.shown {
		grid-template-columns: minmax(0, 1fr);
		margin-top: var(--space-4);
	}
	.shown > dt {
		min-height: 0;
		padding-bottom: 0;
		border-bottom: 0;
	}
	.shown > dd {
		padding-top: var(--space-1);
	}
	.next {
		margin: var(--space-4) 0 0;
		max-width: var(--measure);
	}
</style>
