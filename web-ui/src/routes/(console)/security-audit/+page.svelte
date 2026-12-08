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
	import AuditLogTab, { type AuditFilters } from './AuditLogTab.svelte';
	import EventsTab from './EventsTab.svelte';
	import ForwardingTab from './ForwardingTab.svelte';

	const allowed = can('audit.view');
	const params = untrack(() => page.url.searchParams);

	let tab = $state<AuditTab>(auditTab(params.get('tab')));
	const AUDIT_PARAMS = ['q', 'type', 'from', 'to'] as const;
	/** The page's own title names the open tab: the menu has Log forwarding elsewhere, or not at all */
	const TAB_TITLES: Record<AuditTab, string> = {
		audit: 'security_audit.tab_audit_log',
		events: 'security_audit.tab_server_events',
		forwarding: 'nav.log_forwarding'
	};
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

	// The address is the truth: the shell's tab links (?tab=audit|events|forwarding),
	// a link with a filter and the browser's Back set the tab and the filters
	$effect(() => {
		const now = page.url.searchParams;
		const wanted = auditTab(now.get('tab'));
		const next: AuditFilters = {
			q: now.get('q') ?? '',
			type: now.get('type') ?? '',
			from: now.get('from') ?? '',
			to: now.get('to') ?? ''
		};
		untrack(() => {
			tab = wanted;
			if (AUDIT_PARAMS.some((name) => next[name] !== filters[name])) filters = next;
			opened.add(tab);
		});
	});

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

	$effect(() =>
		onRefresh(() => {
			opened.clear();
			opened.add(tab);
			generation++;
		})
	);
</script>

{#if !allowed}
	<NoAccess />
{:else}
	<div class="page page-wide secaudit-page" data-tab={tab}>
		<div class="page-head">
			<h1>{t(TAB_TITLES[tab])}</h1>
			<p class="page-description">{t('security_audit.audit_page_description')}</p>
		</div>

		<div class="body">
			{#key generation}
				<div class="panels">
					{#if opened.has('audit')}
						<div hidden={tab !== 'audit'}>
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
						<div hidden={tab !== 'events'}><EventsTab /></div>
					{/if}
					{#if opened.has('forwarding')}
						<div hidden={tab !== 'forwarding'}><ForwardingTab /></div>
					{/if}
				</div>
			{/key}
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
