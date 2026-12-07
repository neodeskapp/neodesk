<script lang="ts">
	import { ApiError } from '#lib/api/client.ts';
	import { deleteConnection, type Connection, type DeleteResult } from '#lib/api/wazuh.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Disclosure from '#lib/ui/Disclosure.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Sheet from '#lib/ui/Sheet.svelte';
	import { createForm, FormError } from '#lib/ui/form.svelte.ts';
	import LoginFields from './LoginFields.svelte';
	import SetupSteps from './SetupSteps.svelte';
	import { adminErrors, emptyLogins, fieldForError, loginBody, ownsObjects, sides } from './forms.ts';
	import { setupStepLabel } from './results.ts';

	let {
		connection,
		onclose,
		onchange
	}: {
		connection: Connection;
		onclose: () => void;
		onchange: () => void;
	} = $props();

	let result = $state.raw<DeleteResult>();
	let cleanUp = $state(false);
	let conflict = $state<'busy' | 'changed' | null>(null);
	const owned = $derived(sides.filter((side) => ownsObjects(connection, side)));

	const form = createForm({
		initial: emptyLogins,
		validate: (values) =>
			cleanUp
				? Object.fromEntries(
						Object.entries(adminErrors(values, owned.includes('indexer'), 'delete')).map(([field, key]) => [
							field,
							t(key)
						])
					)
				: undefined,
		submit: async (values) => {
			conflict = null;
			try {
				result = await deleteConnection(
					connection.id,
					cleanUp ? loginBody(values, owned.includes('indexer')) : {}
				);
				onchange();
			} catch (error) {
				if (error instanceof ApiError && (error.code === 'busy' || error.code === 'changed'))
					conflict = error.code;
				throw new FormError(
					error instanceof Error ? error.message : t('errors.server_error'),
					fieldForError(error, values)
				);
			} finally {
				Object.assign(form.values, emptyLogins);
			}
			return emptyLogins;
		}
	});
</script>

<Sheet
	title={t('wazuh.delete_title', { name: connection.name })}
	status={form.status.state === 'error' ? form.status.message : undefined}
	statusTone="error"
	blocking={form.busy}
	{onclose}
>
	<div class="result" aria-live="polite">
		{#if result}
			<Notice
				tone={result.deleted ? 'ok' : 'danger'}
				lang={result.error ? 'en' : undefined}
				message={result.error || t('wazuh.deleted')}
			/>
			<SetupSteps steps={result.steps} />
			{#if result.left_in_wazuh.length}
				<h3>{t('wazuh.left_in_wazuh')}</h3>
				<ul>
					{#each result.left_in_wazuh as item, i (i)}
						{@const side = sides.find((side) => item.startsWith(side + ' '))}
						{@const subject = setupStepLabel(side ? item.slice(side.length + 1) : item)}
						<li>
							{#if side && subject.label}
								<span class="side">{t(`wazuh.side_${side}`)}</span>
								{t(subject.label)} <code>{subject.name}</code>
							{:else}<code>{item}</code>{/if}
						</li>
					{/each}
				</ul>
			{/if}
		{/if}
	</div>
	{#if conflict}<Notice
			tone="warning"
			message={t(conflict === 'busy' ? 'wazuh.busy_help' : 'wazuh.changed_help')}
		/>{/if}
	{#if !result?.deleted}
		<form id={form.id} onsubmit={form.onsubmit} novalidate>
			<p>{t(owned.length ? 'wazuh.delete_with_objects' : 'wazuh.delete_manual')}</p>
			{#if owned.length}
				<Disclosure
					title={t('wazuh.remove_objects')}
					level={3}
					bind:open={cleanUp}
					ontoggle={(open) => {
						if (!open) Object.assign(form.values, emptyLogins);
					}}
				>
					<p>{t('wazuh.admin_once')}</p>
					{#each owned as side (side)}
						{@const user = `${side}_user` as const}
						{@const password = `${side}_password` as const}
						<LoginFields
							{side}
							admin
							bind:user={form.values[user]}
							bind:password={form.values[password]}
							userError={form.errors[user]}
							passwordError={form.errors[password]}
							disabled={form.busy}
						/>
					{/each}
				</Disclosure>
			{/if}
		</form>
	{/if}

	{#snippet footer()}
		<Button class="sheet-footer-start" onclick={onclose} disabled={form.busy}
			>{t(result?.deleted ? 'actions.close' : 'actions.cancel')}</Button
		>
		{#if !result?.deleted}
			<Button variant="danger" type="submit" form={form.id} busy={form.busy}>{t('actions.delete')}</Button>
		{/if}
	{/snippet}
</Sheet>

<style>
	.result {
		display: grid;
		gap: var(--space-2);
		overflow-wrap: anywhere;
	}
	h3,
	ul {
		margin: 0;
	}
	ul {
		padding-inline-start: var(--space-5);
	}
	/* The side (API or indexer) is a column of its own, not part of the sentence */
	.side {
		display: inline-block;
		min-width: 6em;
		margin-inline-end: var(--space-2);
		color: var(--text-muted);
	}
</style>
