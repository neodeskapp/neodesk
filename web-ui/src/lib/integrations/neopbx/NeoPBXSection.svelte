<!--
  Settings › Integrations › NeoPBX (server.config): the link to a NeoPBX
  phone system (docs/neopbx.md). It shows whether the link is on, the
  console address and whether a token is stored; Change opens the sheet,
  Test asks NeoPBX with what is stored and says what came back.
-->
<script lang="ts">
	import { getNeoPBXLink, testNeoPBXLink, failureKey, type NeoPBXLink } from '#lib/api/neopbx.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Facts, { type Fact } from '#lib/ui/Facts.svelte';
	import FormStatus from '#lib/ui/FormStatus.svelte';
	import States from '#lib/ui/States.svelte';
	import Status from '#lib/ui/Status.svelte';
	import SettingsGroup from '#lib/ui/settings/SettingsGroup.svelte';
	import NeoPBXSheet from './NeoPBXSheet.svelte';

	let link = $state.raw<NeoPBXLink | null>(null);
	let error = $state('');
	let editing = $state(false);
	let testing = $state(false);
	let result = $state<{ message: string; tone: 'ok' | 'error' } | null>(null);
	let pending: AbortController | undefined;

	async function load() {
		pending?.abort();
		const request = new AbortController();
		pending = request;
		error = '';
		try {
			const got = await getNeoPBXLink(request.signal);
			if (!request.signal.aborted) link = got;
		} catch (err) {
			if (!request.signal.aborted) error = err instanceof Error ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		void load();
		return () => pending?.abort();
	});

	async function test() {
		testing = true;
		result = null;
		try {
			const r = await testNeoPBXLink();
			result = r.ok
				? { message: t('neopbx.test_ok', { ms: r.duration_ms }), tone: 'ok' }
				: { message: t(failureKey(r.error)), tone: 'error' };
		} catch (err) {
			result = { message: err instanceof Error ? err.message : t('errors.server_error'), tone: 'error' };
		} finally {
			testing = false;
		}
	}

	const facts = $derived<Fact[]>(
		link
			? [
					{ label: t('neopbx.state'), value: stateValue },
					{ label: t('neopbx.address'), value: link.url, empty: t('neopbx.no_address') },
					{
						label: t('neopbx.token'),
						value: link.token_set ? t('neopbx.token_stored') : t('neopbx.token_none')
					}
				]
			: []
	);
</script>

{#snippet stateValue()}<Status
		tone={link?.enabled ? 'good' : 'neutral'}
		label={link?.enabled ? t('neopbx.on') : t('neopbx.off')}
	/>{/snippet}

<SettingsGroup id="neopbx-section" title={t('neopbx.title')} description={t('neopbx.section_description')}>
	{#snippet actions()}
		<Button
			id="neopbx-test"
			disabled={!link?.url || !link?.token_set}
			busy={testing}
			onclick={() => void test()}>{t('neopbx.test')}</Button
		>
		<Button id="neopbx-change" disabled={!link} onclick={() => (editing = true)}>{t('neopbx.change')}</Button>
	{/snippet}
	<div class="neopbx" data-search-skip>
		{#if error}
			<States kind="error" message={error} onretry={load} />
		{:else if !link}
			<States kind="loading" />
		{:else}
			<Facts items={facts} label={t('neopbx.title')} />
			{#if result}<FormStatus message={result.message} tone={result.tone} />{/if}
		{/if}
	</div>
</SettingsGroup>

{#if editing && link}
	<NeoPBXSheet
		{link}
		onclose={() => (editing = false)}
		onsaved={(saved) => {
			link = saved;
			editing = false;
			result = { message: t('neopbx.saved'), tone: 'ok' };
		}}
	/>
{/if}

<style>
	.neopbx {
		padding-inline: var(--row-pad-x);
		overflow-wrap: anywhere;
	}
</style>
