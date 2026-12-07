<script lang="ts">
	import { getRoles, type Roles } from '#lib/api/wazuh.ts';
	import { i18n, t } from '#lib/i18n/i18n.svelte.ts';
	import FormSection from '#lib/ui/FormSection.svelte';
	import States from '#lib/ui/States.svelte';
	import CopyBlock from './CopyBlock.svelte';
	import { wazuhDocsHref } from './docs.ts';
	import { indexPurpose } from './results.ts';

	let roles = $state.raw<Roles>();
	let error = $state('');
	let request: AbortController | undefined;

	async function load() {
		request?.abort();
		const current = new AbortController();
		request = current;
		error = '';
		try {
			roles = await getRoles(current.signal);
		} catch (err) {
			if (!current.signal.aborted) error = err instanceof Error ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		void load();
		return () => request?.abort();
	});

	const indexer = $derived.by(() => {
		const role = roles?.indexer;
		return (
			role && {
				[role.name]: {
					cluster_permissions: role.cluster_permissions,
					index_permissions: role.index_patterns.map(({ pattern }) => ({
						index_patterns: [pattern],
						allowed_actions: role.allowed_actions
					}))
				}
			}
		);
	});
</script>

{#if error}
	<States kind="error" message={error} onretry={load} />
{:else if !roles}
	<States kind="loading" />
{:else}
	<FormSection title={t('wazuh.api_role')}>
		<p class="mono">{roles.api.name}</p>
		<CopyBlock label={t('wazuh.api_policies')} value={JSON.stringify(roles.api.policies, null, 2)} />
	</FormSection>
	<FormSection title={t('wazuh.indexer_role')}>
		<CopyBlock label={t('wazuh.indexer_role')} value={JSON.stringify(indexer, null, 2)} />
		<ul>
			{#each roles.indexer.index_patterns as pattern (pattern.pattern)}
				{@const purpose = indexPurpose[pattern.pattern]}
				<li>
					<code>{pattern.pattern}</code>
					{#if purpose}<span>{t(purpose)}</span>{/if}
					<span>({t('wazuh.version')} {pattern.since_version}+)</span>
				</li>
			{/each}
		</ul>
	</FormSection>
	<p>
		<a
			href={wazuhDocsHref('let-neodesk-create-the-users', i18n.lang)}
			target="_blank"
			rel="noopener noreferrer">{t('wazuh.setup_docs')}</a
		>
	</p>
{/if}

<style>
	p,
	ul {
		margin: 0;
		overflow-wrap: anywhere;
	}
</style>
