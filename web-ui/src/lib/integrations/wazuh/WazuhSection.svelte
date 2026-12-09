<script lang="ts">
	import { replaceState } from '$app/navigation';
	import { page } from '$app/state';
	import { untrack } from 'svelte';
	import {
		listConnections,
		type Connection,
		type ConnectionListEntry,
		type OrganizationScope
	} from '#lib/api/wazuh.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import RowList from '#lib/ui/RowList.svelte';
	import States from '#lib/ui/States.svelte';
	import Status from '#lib/ui/Status.svelte';
	import SettingsGroup from '#lib/ui/settings/SettingsGroup.svelte';
	import ConnectionFormSheet from './ConnectionFormSheet.svelte';
	import ConnectionSheet from './ConnectionSheet.svelte';
	import DeleteConnectionSheet from './DeleteConnectionSheet.svelte';
	import { wazuhReach } from './reach.svelte.ts';
	import EventResult from './EventResult.svelte';
	import { testState } from './results.ts';
	import { alertsHref } from './alerts.ts';
	import { link } from '#lib/nav.ts';

	type View =
		| { page: 'connection'; id: string; name: string }
		| { page: 'edit'; original: Connection | null }
		| { page: 'delete'; connection: Connection };

	let entries = $state.raw<ConnectionListEntry[]>();
	let organizations = $state.raw<OrganizationScope[]>([]);
	let error = $state('');
	let view = $state.raw<View | null>(null);
	const connectionParam = 'wazuhConnection';
	let pending: AbortController | undefined;

	async function load() {
		pending?.abort();
		const request = new AbortController();
		pending = request;
		error = '';
		try {
			const list = await listConnections(request.signal);
			if (request.signal.aborted) return;
			entries = list.connections;
			if (view?.page === 'connection') {
				const { id } = view;
				const name = list.connections.find((entry) => entry.id === id)?.name;
				if (name && name !== view.name) view = { ...view, name };
			}
			organizations = list.organizations;
			wazuhReach.serverWide = list.server_wide;
		} catch (err) {
			if (!request.signal.aborted) error = err instanceof Error ? err.message : t('errors.server_error');
		}
	}

	$effect(() => {
		untrack(() => {
			const id = page.url.searchParams.get(connectionParam);
			if (id) showConnection(id);
			void load();
		});
		return () => pending?.abort();
	});

	function rememberConnection(id?: string) {
		const url = new URL(location.href);
		if (id) url.searchParams.set(connectionParam, id);
		else url.searchParams.delete(connectionParam);
		// Keep the opened connection on this Settings page.
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		replaceState(url, page.state);
	}

	function showConnection(id: string) {
		const name = entries?.find((entry) => entry.id === id)?.name ?? t('wazuh.title');
		view = { page: 'connection', id, name };
	}

	function open(id: string) {
		showConnection(id);
		rememberConnection(id);
	}

	function close() {
		rememberConnection();
		view = null;
		void load();
	}
</script>

<SettingsGroup id="wazuh-section" title={t('wazuh.title')} description={t('wazuh.section_description')}>
	{#snippet actions()}
		<!-- An organization's admin makes connections of its organizations only -->
		<Button
			id="wazuh-add"
			disabled={!entries || (!wazuhReach.serverWide && !organizations.length)}
			onclick={() => (view = { page: 'edit', original: null })}>{t('wazuh.add')}</Button
		>
	{/snippet}
	<div class="connections" data-search-skip>
		{#if error}
			<States kind="error" message={error} onretry={load} />
		{:else if !entries}
			<States kind="loading" />
		{:else if !entries.length}
			<States message={t('wazuh.empty')} />
		{:else}
			<RowList label={t('wazuh.connections')}>
				{#each entries as entry (entry.id)}
					<ListRow title={entry.name} onclick={() => open(entry.id)}>
						{#snippet sub()}
							<span class="scope"
								>{entry.scope === 'server'
									? t('recordings.scope_server')
									: (organizations.find((org) => org.id === entry.org_id)?.name ?? entry.org_id)}</span
							>
							{#if entry.version}<span class="scope"
									>{t('wazuh.detected_version', { version: entry.version })}</span
								>{/if}
							{#if entry.cluster_name}<span class="scope"
									>{t('wazuh.detected_cluster', { cluster: entry.cluster_name })}</span
								>{/if}
						{/snippet}
						{#snippet end()}
							{@const state = testState(entry)}
							<span class="row-status">
								<span class="states">
									<Status
										tone={state === 'ok' ? 'good' : state === 'failed' ? 'danger' : 'neutral'}
										label={t(`wazuh.test_${state}`)}
									/>
									{#if entry.orphaned}<Status tone="warning" label={t('wazuh.orphaned_short')} />{/if}
									{#if entry.setup_running}<Status tone="waiting" label={t('wazuh.busy_short')} />{/if}
								</span>
								<span class="events">
									{#if !entry.events.enabled || entry.events.state === 'disabled'}<span
											>{t('wazuh.events_off')}</span
										>
									{:else}<EventResult target={entry.events} compact />{/if}
								</span>
							</span>
						{/snippet}
					</ListRow>
				{/each}
			</RowList>
			{#if entries.some((entry) => entry.sync.alerts)}
				<p class="all-alerts"><a href={link(alertsHref())}>{t('wazuh_alerts.all_title')}</a></p>
			{/if}
		{/if}
	</div>
</SettingsGroup>

{#if view?.page === 'connection'}
	{#key view.id}
		<ConnectionSheet
			id={view.id}
			name={view.name}
			{organizations}
			onclose={close}
			onchange={load}
			onedit={(original) => (view = { page: 'edit', original })}
			ondelete={(connection) => (view = { page: 'delete', connection })}
		/>
	{/key}
{:else if view?.page === 'edit'}
	<ConnectionFormSheet
		original={view.original}
		{organizations}
		serverWide={wazuhReach.serverWide}
		onclose={close}
		onopen={open}
		onchange={load}
	/>
{:else if view?.page === 'delete'}
	<DeleteConnectionSheet connection={view.connection} onclose={close} onchange={load} />
{/if}

<style>
	.connections {
		padding-inline: var(--row-pad-x);
		overflow-wrap: anywhere;
	}
	.connections :global(.list) {
		border-top: 0;
	}
	.scope {
		display: block;
	}
	.all-alerts {
		margin: var(--space-2) 0 0;
	}
	.row-status {
		min-inline-size: min(12rem, 100%);
	}
	.row-status,
	.states,
	.events {
		display: grid;
		gap: var(--space-1);
		text-align: start;
	}
</style>
