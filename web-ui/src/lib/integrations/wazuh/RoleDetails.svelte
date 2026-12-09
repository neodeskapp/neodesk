<script lang="ts">
	import { getRoles, type Roles } from '#lib/api/wazuh.ts';
	import { i18n, t } from '#lib/i18n/i18n.svelte.ts';
	import FormSection from '#lib/ui/FormSection.svelte';
	import States from '#lib/ui/States.svelte';
	import CopyBlock from './CopyBlock.svelte';
	import { wazuhDocsHref } from './docs.ts';
	import { indexPurpose, roleNoteKey } from './results.ts';

	// connectionID: the role of that connection, narrowed to its agent
	// group for an organization's one-group connection; none: the full role
	let { connectionID = '' }: { connectionID?: string } = $props();

	let roles = $state.raw<Roles>();
	let error = $state('');
	let request: AbortController | undefined;

	async function load() {
		request?.abort();
		const current = new AbortController();
		request = current;
		error = '';
		try {
			roles = await getRoles(current.signal, connectionID || undefined);
		} catch (err) {
			if (!current.signal.aborted) error = err instanceof Error ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		void connectionID;
		void load();
		return () => request?.abort();
	});

	// What reaches past an organization's group, said next to it
	const noted = $derived(roles?.api.permissions.filter((permission) => permission.note) ?? []);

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
		{#if noted.length}
			<ul class="notes">
				{#each noted as permission (permission.action + permission.resource)}
					{@const key = roleNoteKey(permission)}
					<li>
						<code>{permission.action}</code> <code>{permission.resource}</code>
						{#if key}<p>{t(key)}</p>{:else}<p lang="en">{permission.note}</p>{/if}
					</li>
				{/each}
			</ul>
		{/if}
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
	.notes p {
		color: var(--text-muted);
	}
</style>
