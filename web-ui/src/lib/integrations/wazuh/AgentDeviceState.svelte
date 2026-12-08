<script lang="ts">
	import { severities, type DeviceState, type StateListTarget } from '#lib/api/wazuh-state.ts';
	import { formatDateTime, formatNumber, formatPercent } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	import Time from '#lib/ui/Time.svelte';
	import { clientPolicyWaiting, earlierClientPolicy, inventoryCounts, stateView } from './device-state.ts';

	let {
		state,
		platform,
		admin,
		onopen
	}: {
		state: DeviceState;
		/** The agent's operating system platform as Wazuh names it */
		platform: string;
		admin: boolean;
		onopen: (target: StateListTarget, opener: HTMLElement, label?: string) => void;
	} = $props();

	const uid = $props.id();
	const vuln = $derived(state.vulnerabilities);
	const sca = $derived(state.sca);
	const inv = $derived(state.inventory);
	const vulnView = $derived(stateView(state.vulnerabilities_state, admin));
	const scaView = $derived(stateView(state.sca_state, admin));
	const invView = $derived(stateView(state.inventory_state, admin));
	const counts = $derived(inv ? inventoryCounts(inv, platform) : []);
	const policyWaiting = $derived(clientPolicyWaiting(state));
</script>

{#if vulnView !== 'hidden' && (vulnView !== 'data' || vuln)}
	<section aria-labelledby="{uid}-vulnerabilities">
		<header>
			<h4 id="{uid}-vulnerabilities">{t('wazuh_state.vulnerabilities')}</h4>
			{#if vulnView === 'data' && vuln}
				<Button size="sm" onclick={(e) => onopen({ kind: 'vulnerabilities' }, e.currentTarget)}
					>{t('wazuh_state.show_all')}</Button
				>
			{/if}
		</header>
		{#if vulnView === 'data' && vuln}
			<dl class="facts">
				{#each severities as severity (severity)}
					<div>
						<dt>{t(`wazuh_state.${severity}`)}</dt>
						<dd>{formatNumber(vuln[severity])}</dd>
					</div>
				{/each}
				{#if vuln.worst_cve}
					<div>
						<dt>{t('wazuh_state.worst')}</dt>
						<dd title={vuln.worst_cve.id}>{vuln.worst_cve.id} ({formatNumber(vuln.worst_cve.score)})</dd>
					</div>
				{/if}
				<div>
					<dt>{t('wazuh_state.last_detection')}</dt>
					<dd><Time value={vuln.last_detection_at} /></dd>
				</div>
			</dl>
		{:else if vulnView !== 'data'}
			<p>{t(`wazuh_state.status_${vulnView}`)}</p>
		{/if}
	</section>
{/if}

{#if scaView !== 'hidden' && (scaView !== 'data' || sca)}
	<section aria-labelledby="{uid}-sca">
		<h4 id="{uid}-sca">{t('wazuh_state.sca')}</h4>
		{#if scaView === 'data' && sca}
			{#if sca.score !== null}
				<dl class="facts">
					<div>
						<dt>{t('wazuh_state.score')}</dt>
						<dd aria-describedby="{uid}-score-help"><strong>{formatPercent(sca.score)}</strong></dd>
					</div>
				</dl>
				<p id="{uid}-score-help">
					{t('wazuh_state.score_help')}
					{#if state.sca_policy_results === 'earlier'}{t('wazuh_state.score_without_earlier')}{/if}
				</p>
			{/if}
			{#each sca.policies as policy (policy.id)}
				<div class="policy">
					<Button
						size="sm"
						title={policy.name || policy.id}
						onclick={(e) =>
							onopen({ kind: 'sca', policy: policy.id }, e.currentTarget, policy.name || policy.id)}
						>{policy.name || policy.id}</Button
					>
					{#if earlierClientPolicy(state, policy.id)}
						<p class="earlier">{t('wazuh_state.client_policy_earlier')}</p>
					{/if}
					<dl class="facts">
						<div>
							<dt>{t('wazuh_state.score')}</dt>
							<dd>{formatPercent(policy.score)}</dd>
						</div>
						<div>
							<dt>{t('wazuh_state.passed')}</dt>
							<dd>{formatNumber(policy.pass_count)}</dd>
						</div>
						<div>
							<dt>{t('wazuh_state.failed')}</dt>
							<dd>{formatNumber(policy.fail_count)}</dd>
						</div>
						<div>
							<dt>{t('wazuh_state.not_applicable')}</dt>
							<dd>{formatNumber(policy.not_applicable_count)}</dd>
						</div>
						<div>
							<dt>{t('wazuh_state.last_scan')}</dt>
							<dd><Time value={policy.last_scan_at} /></dd>
						</div>
					</dl>
				</div>
			{/each}
			{#if sca.policies_truncated}<p>{t('wazuh_state.policies_truncated')}</p>{/if}
			{#if policyWaiting}<p title={state.sca_policy_file}>{t('wazuh_state.client_policy_waiting')}</p>{/if}
		{:else if scaView === 'no_scan' && state.sca_next_at}
			<p>{t('wazuh_state.sca_no_scan_next', { time: formatDateTime(state.sca_next_at) })}</p>
			{#if policyWaiting}<p title={state.sca_policy_file}>{t('wazuh_state.client_policy_waiting')}</p>{/if}
		{:else if scaView === 'awaiting_sync' && state.sca_next_at}
			<p>{t('wazuh_state.sca_awaiting_next', { time: formatDateTime(state.sca_next_at) })}</p>
		{:else if scaView !== 'data'}
			<p>{t(`wazuh_state.status_${scaView}`)}</p>
		{/if}
	</section>
{/if}

{#if invView !== 'hidden' && (invView !== 'data' || inv)}
	<section aria-labelledby="{uid}-inventory">
		<h4 id="{uid}-inventory">{t('wazuh_state.inventory')}</h4>
		{#if invView === 'data' && inv}
			<dl class="facts">
				<div>
					<dt>{t('wazuh_state.serial')}</dt>
					<dd title={inv.serial_number}>{inv.serial_number || '—'}</dd>
				</div>
				<div>
					<dt>{t('wazuh_state.network-cards')}</dt>
					<dd>
						{#if inv.network_cards?.length}
							<ul aria-label={t('wazuh_state.network-cards')}>
								{#each inv.network_cards as card, i (i)}
									<li title={card.name + ' ' + card.mac_address}>
										{card.name || '—'}
										{#if card.mac_address}<span class="mac">{card.mac_address}</span>{/if}
									</li>
								{/each}
							</ul>
						{:else if inv.mac_addresses?.length}
							<ul aria-label={t('wazuh_state.mac_address')}>
								{#each inv.mac_addresses as address (address)}<li title={address}>{address}</li>{/each}
							</ul>
						{/if}
						{#if inv.network_card_count !== 0}
							<Button size="sm" onclick={(e) => onopen({ kind: 'network-cards' }, e.currentTarget)}
								>{t('wazuh_state.show_all')}</Button
							>
						{:else}
							{formatNumber(0)}
						{/if}
					</dd>
				</div>
				{#each counts as [kind, count] (kind)}
					<div>
						<dt>{t(`wazuh_state.${kind}`)}</dt>
						<dd>
							{#if count === null}
								{t('wazuh_state.version_unavailable')}
							{:else if count > 0}
								<Button
									size="sm"
									aria-label={`${t(`wazuh_state.${kind}`)}, ${t('wazuh_state.row_count', { count: formatNumber(count) })}`}
									onclick={(e) => onopen({ kind }, e.currentTarget)}>{formatNumber(count)}</Button
								>
							{:else}
								{formatNumber(count)}
							{/if}
						</dd>
					</div>
				{/each}
			</dl>
			<div>
				<Button size="sm" onclick={(e) => onopen({ kind: 'packages' }, e.currentTarget)}
					>{t('wazuh_state.packages')}</Button
				>
			</div>
		{:else if invView !== 'data'}
			<p>{t(`wazuh_state.status_${invView}`)}</p>
		{/if}
	</section>
{/if}

<style>
	section,
	.policy {
		display: grid;
		gap: var(--space-2);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	section {
		border-block-start: 1px solid var(--border);
		padding-block-start: var(--space-3);
	}
	header,
	.facts {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-2) var(--space-4);
	}
	header {
		justify-content: space-between;
	}
	h4,
	p,
	dl,
	dd,
	ul {
		margin: 0;
	}
	dt,
	p {
		color: var(--text-secondary);
	}
	.facts > div {
		min-width: 0;
	}
	.policy {
		justify-items: start;
	}
	.policy .earlier {
		font-style: italic;
	}
	.policy :global(button) {
		white-space: normal;
		text-align: start;
		overflow-wrap: anywhere;
	}
	ul {
		list-style: none;
		padding: 0;
	}
	.mac {
		color: var(--text-secondary);
		font-variant-numeric: tabular-nums;
	}
</style>
