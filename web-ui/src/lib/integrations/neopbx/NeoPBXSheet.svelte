<!--
  Change the link to NeoPBX: the console address, the API token
  (write-only: left empty it keeps the stored one, and a new host needs it
  again), whether the link is on, and whether accounts find their
  extension by e-mail address.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import { ApiError } from '#lib/api/client.ts';
	import { saveNeoPBXLink, type NeoPBXLink, type NeoPBXLinkInput } from '#lib/api/neopbx.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Checkbox from '#lib/ui/Checkbox.svelte';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import { createForm, FormError } from '#lib/ui/form.svelte.ts';
	import { linkBody, linkProblems, type LinkValues } from './link.ts';

	let {
		link,
		onclose,
		onsaved
	}: { link: NeoPBXLink; onclose: () => void; onsaved: (saved: NeoPBXLink) => void } = $props();

	const PROBLEM: Record<string, string> = {
		address: 'neopbx.address_invalid',
		token: 'neopbx.token_required'
	};

	const form = createForm<LinkValues>({
		id: 'neopbx-form',
		initial: untrack(() => ({
			url: link.url,
			token: '',
			enabled: link.enabled,
			matchEmail: link.match_email
		})),
		validate: (v) => {
			const out: Record<string, string> = {};
			for (const [field, code] of Object.entries(linkProblems(v, link)))
				out[field] = t(PROBLEM[code] ?? code);
			return Object.keys(out).length ? out : null;
		},
		submit: async (v) => {
			const body: NeoPBXLinkInput = linkBody(v);
			try {
				onsaved(await saveNeoPBXLink(body));
			} catch (err) {
				if (
					err instanceof ApiError &&
					(err.code === 'address' || err.code === 'token' || err.code === 'incomplete')
				)
					throw new FormError(err.message, err.code === 'address' ? 'url' : 'token');
				throw err;
			}
		}
	});
</script>

<Sheet
	title={t('neopbx.change_title')}
	subtitle={t('neopbx.sheet_description')}
	status={form.status.message}
	statusTone={form.status.state === 'error' ? 'error' : 'neutral'}
	class="neopbx-sheet"
	{onclose}
>
	<form id={form.id} onsubmit={form.onsubmit} novalidate>
		<Field label={t('neopbx.address')} hint={t('neopbx.address_hint')} error={form.errors.url}>
			{#snippet children(f)}<Input
					{...f}
					type="url"
					inputmode="url"
					spellcheck="false"
					data-autofocus
					bind:value={form.values.url}
				/>{/snippet}
		</Field>
		<Field
			label={t('neopbx.token')}
			hint={link.token_set ? t('neopbx.token_keep_hint') : t('neopbx.token_hint')}
			error={form.errors.token}
		>
			{#snippet children(f)}<Input
					{...f}
					type="password"
					autocomplete="new-password"
					bind:value={form.values.token}
				/>{/snippet}
		</Field>
		<Checkbox
			label={t('neopbx.enabled')}
			hint={t('neopbx.enabled_hint')}
			bind:checked={form.values.enabled}
		/>
		<Checkbox
			label={t('neopbx.match_email')}
			hint={t('neopbx.match_email_hint')}
			bind:checked={form.values.matchEmail}
		/>
	</form>
	{#snippet footer()}
		<Button class="sheet-footer-start" onclick={onclose}>{t('actions.cancel')}</Button>
		<Button variant="primary" type="submit" form={form.id} busy={form.busy}>{t('actions.save')}</Button>
	{/snippet}
</Sheet>
