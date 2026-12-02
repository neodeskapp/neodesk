<!--
  Audit log (/security-audit, audit.view): the console audit log and the
  server's own events, and Forwarding: how long both are kept, the check
  of the audit log's hash chain and the SIEM targets. Each tab loads when
  it is first opened. Your own
  sessions are on Your account (/account#sessions; ?tab=sessions leads
  there, lib/redirects.ts). The security checks and the hardening settings
  are on Security checks (/security-checks); their old addresses
  (?tab=overview, hardening, vulnerabilities) lead there (lib/redirects.ts).

  URL: ?tab=audit|events|forwarding follows the open tab; on the audit log
  ?q=, ?type=, ?from= and ?to= fill the search, the filter and the date
  range and follow them.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { page } from '$app/state';
	import { replaceState } from '$app/navigation';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import NoAccess from '#lib/shell/NoAccess.svelte';
	import { auditTab, type AuditTab } from '#lib/people/audit.ts';
	import { onRefresh } from '#lib/shell/page.svelte.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import Tabs from '#lib/ui/Tabs.svelte';
	import AuditLogTab, { type AuditFilters } from './AuditLogTab.svelte';
	import EventsTab from './EventsTab.svelte';
	import ForwardingTab from './ForwardingTab.svelte';

	const allowed = can('audit.view');
	const params = untrack(() => page.url.searchParams);

	let tab = $state<AuditTab>(auditTab(params.get('tab')));
	const AUDIT_PARAMS = ['q', 'type', 'from', 'to'] as const;
	let filters = $state.raw<AuditFilters>({
		q: params.get('q') ?? '',
		type: params.get('type') ?? '',
		from: params.get('from') ?? '',
		to: params.get('to') ?? ''
	});
	/** Tabs opened once stay mounted (hidden), so going back does not load again */
	const opened = new SvelteSet<AuditTab>([untrack(() => tab)]);
	/** Bumped by Refresh: the open tab mounts again and loads */
	let generation = $state(0);

	function writeUrl() {
		const url = new URL(location.href);
		url.searchParams.set('tab', tab);
		for (const name of AUDIT_PARAMS) {
			if (tab === 'audit' && filters[name]) url.searchParams.set(name, filters[name]);
			else url.searchParams.delete(name);
		}
		// This page's own address with another tab or search
		// eslint-disable-next-line svelte/no-navigation-without-resolve
		replaceState(url, page.state);
	}

	function pick(id: string) {
		tab = auditTab(id);
		if (tab !== 'audit') filters = { q: '', type: '', from: '', to: '' };
		opened.add(tab);
		writeUrl();
	}

	$effect(() =>
		onRefresh(() => {
			opened.clear();
			opened.add(tab);
			generation++;
		})
	);

	const tabs = $derived([
		{ id: 'audit', label: t('security_audit.tab_audit_log') },
		{ id: 'events', label: t('security_audit.tab_server_events') },
		{ id: 'forwarding', label: t('auditforward.tab') }
	]);
</script>

{#if !allowed}
	<NoAccess />
{:else}
	<div class="page page-wide secaudit-page">
		<div class="page-head">
			<h1>{t('security_audit.tab_audit_log')}</h1>
			<p class="page-description">{t('security_audit.audit_page_description')}</p>
		</div>

		<div class="body">
			<Tabs {tabs} value={tab} label={t('security_audit.tab_audit_log')} onchange={pick}>
				{#snippet children(current)}
					{#key generation}
						<div class="panels">
							{#if opened.has('audit')}
								<div hidden={current !== 'audit'}>
									<AuditLogTab
										{filters}
										onfilter={(next) => {
											filters = next;
											writeUrl();
										}}
									/>
								</div>
							{/if}
							{#if opened.has('events')}
								<div hidden={current !== 'events'}><EventsTab /></div>
							{/if}
							{#if opened.has('forwarding')}
								<div hidden={current !== 'forwarding'}><ForwardingTab /></div>
							{/if}
						</div>
					{/key}
				{/snippet}
			</Tabs>
		</div>
	</div>
{/if}

<style>
	.body {
		display: flex;
		flex-direction: column;
		gap: var(--space-5);
	}
</style>
