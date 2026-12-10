<script lang="ts">
	import type { TestResult } from '#lib/api/wazuh.ts';
	import { i18n, t, tn } from '#lib/i18n/i18n.svelte.ts';
	import Disclosure from '#lib/ui/Disclosure.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import Status from '#lib/ui/Status.svelte';
	import Time from '#lib/ui/Time.svelte';
	import { testDetails } from './results.ts';

	let { result }: { result: TestResult } = $props();
	const report = $derived(testDetails(result));
</script>

<div class="test-report">
	<p class="summary">
		<Status
			tone={result.ok ? 'good' : 'danger'}
			label={t(result.ok ? 'wazuh.test_ok' : 'wazuh.test_failed')}
		/>
		<Time value={result.tested_at} relativeLocale={i18n.lang} />
	</p>
	{#if !result.stored}<Notice tone="warning" message={t('wazuh.test_unsaved')} />{/if}

	{#if report.permissions.length}
		<section>
			<h4>{t('wazuh.missing_permissions')}</h4>
			<ul>
				{#each report.permissions as permission, i (i)}
					<li>
						<code
							>{t('wazuh.permission_on', { action: permission.action, resource: permission.resource })}</code
						>
						<p lang="en">{permission.purpose}</p>
						{#if permission.note}<p lang="en">{permission.note}</p>{/if}
						{#if permission.denied?.length}
							<p><strong>{t('wazuh.denied_resources')}</strong></p>
							<ul>
								{#each permission.denied as resource, j (j)}<li><code>{resource}</code></li>{/each}
							</ul>
						{/if}
					</li>
				{/each}
			</ul>
		</section>
	{/if}

	{#if report.unreadableIndices.length}
		<section>
			<h4>{t('wazuh.unreadable_indices')}</h4>
			<ul>
				{#each report.unreadableIndices as pattern, i (i)}<li><code>{pattern}</code></li>{/each}
			</ul>
		</section>
	{/if}

	{#if report.warnings.length}
		<section>
			<h4>{t('wazuh.warnings')}</h4>
			<ul>
				{#each report.warnings as stage, i (i)}<li lang="en">{stage.message}</li>{/each}
			</ul>
		</section>
	{/if}

	{#if report.hiddenCount}
		<p>{tn('wazuh.hidden_values_one', 'wazuh.hidden_values', report.hiddenCount)}</p>
	{/if}

	<Disclosure title={t('wazuh.test_stages')} level={4} open>
		<ol class="stages">
			{#each report.stages as stage, i (i)}
				<li>
					<div class="summary">
						<strong>{t(stage.label)}</strong>
						<Status tone={stage.tone} label={t(`wazuh.stage_${stage.state}`)} />
					</div>
					{#if stage.subject}<code>{stage.subject}</code>{/if}
					<p lang="en">{stage.message}</p>
				</li>
			{/each}
		</ol>
	</Disclosure>
</div>

<style>
	.test-report {
		display: grid;
		gap: var(--space-3);
		overflow-wrap: anywhere;
	}
	.summary {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	p,
	h4,
	ul,
	ol {
		margin: 0;
	}
	ul,
	ol {
		padding-inline-start: var(--space-5);
	}
	li {
		margin-block: var(--space-1);
	}
	.stages li {
		padding-block: var(--space-2);
		border-top: 1px solid var(--rule);
	}
	.stages p {
		color: var(--text-muted);
	}
</style>
