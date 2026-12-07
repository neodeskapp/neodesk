<!--
  The rules tab's hint on rules that have been off, not paused, for more
  than 30 days (snooze.ts longOff): their names, each one opening the
  rule's sheet when the person may edit it. Nothing when there are none.
-->
<script lang="ts">
	import type { AlertRule } from '#lib/api/automation.ts';
	import { tn } from '#lib/i18n/i18n.svelte.ts';
	import { longOffRules } from '#lib/maintenance/rule-snooze.ts';
	import Button from '#lib/ui/Button.svelte';
	import Notice from '#lib/ui/Notice.svelte';
	import { ruleNameText } from '#lib/integrations/wazuh/alerts.ts';

	let { rules, onopen }: { rules: AlertRule[]; onopen?: (rule: AlertRule) => void } = $props();

	const off = $derived(longOffRules(rules, new Date()));
</script>

{#if off.length}
	<Notice class="long-off" data-testid="long-off-hint">
		<p>
			{tn('maintenance.rule_long_off_one', 'maintenance.rule_long_off_many', off.length)}
		</p>
		<ul class="long-off-list">
			{#each off as r (r.id)}
				<li>
					{#if onopen}
						<Button variant="link" onclick={() => onopen(r)}>{ruleNameText(r.name)}</Button>
					{:else}
						{ruleNameText(r.name)}
					{/if}
				</li>
			{/each}
		</ul>
	</Notice>
{/if}

<style>
	.long-off-list {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-4);
		margin: var(--space-1) 0 0;
		padding: 0;
		list-style: none;
	}
</style>
