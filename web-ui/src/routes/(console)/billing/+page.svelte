<!--
  Billing (/billing, Activity section; /commercialization before, which
  leads here): one page with the tabs Packages, Sessions and Reports
  (?tab=packages|sessions|reports follows the open tab; the old overview
  and settings are Packages). ?settings=1 or ?tab=settings opens the
  billing settings (#billing-settings-panel) on Packages. A warning above
  the tabs when the server clock is not in sync. The page needs
  billing.view; the tabs hide what billing.manage, billing.reports and
  billing.export allow.
-->
<script lang="ts">
	import { untrack } from 'svelte';
	import { page } from '$app/state';
	import { timesyncStatus } from '#lib/api/billing.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { setPageTitle } from '#lib/shell/page.svelte.ts';
	import { can } from '#lib/state/session.svelte.ts';
	import { billingTab, opensSettings, type BillingTab } from '#lib/serverarea/billing.ts';
	import NoAccess from '#lib/shell/NoAccess.svelte';
	import Button from '#lib/ui/Button.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import ReadOnlyHint from '#lib/ui/ReadOnlyHint.svelte';
	import { ICONS } from '#lib/util/display.ts';
	import PackagesView from './PackagesView.svelte';
	import SessionsView from './SessionsView.svelte';

	let tab = $state<BillingTab>(billingTab(untrack(() => page.url.searchParams.get('tab'))));
	const settingsOpen = $derived(
		opensSettings(page.url.searchParams) || page.url.hash === '#billing-settings-panel'
	);
	const title = $derived(t('nav.commercialization'));
	const allowed = $derived(can('billing.view'));
	const canManage = $derived(can('billing.manage'));

	$effect(() => setPageTitle(title));

	// Driven by the shell's entry tab links (?tab=packages|sessions|reports)
	$effect(() => {
		const wanted = billingTab(page.url.searchParams.get('tab'));
		untrack(() => {
			if (wanted !== tab) tab = wanted;
		});
	});

	let unsynced = $state(false);
	$effect(() => {
		if (!allowed) return;
		untrack(() =>
			timesyncStatus().then(
				(s) => (unsynced = !s.synced),
				() => {
					/* no banner when the check itself fails, as before */
				}
			)
		);
	});

	let packagesView = $state<ReturnType<typeof PackagesView> | null>(null);
</script>

{#if !allowed}
	<NoAccess />
{:else}
	<div class="page page-wide billing-page" data-tab={tab}>
		<div class="page-head">
			<h1>{title}</h1>
			{#if tab === 'packages' && canManage}
				<div class="page-actions">
					<Button
						class="package-new"
						variant="primary"
						icon={ICONS.add}
						onclick={() => packagesView?.newPackage()}>{t('commercialization.packages.new')}</Button
					>
				</div>
			{/if}
			<p class="page-description">{t(`commercialization.ui.${tab}_description`)}</p>
		</div>
		<ReadOnlyHint writes={['billing.manage', 'billing.reports']} />

		{#if unsynced}
			<Notice tone="warning" message={t('commercialization.clock.unsynced')} />
		{/if}

		{#key tab}
			{#if tab === 'packages'}
				<PackagesView bind:this={packagesView} {canManage} {settingsOpen} />
			{:else}
				<SessionsView
					part={tab === 'reports' ? 'reports' : 'sessions'}
					{canManage}
					canWrite={can('billing.reports')}
					canExport={can('billing.export')}
				/>
			{/if}
		{/key}
	</div>
{/if}
