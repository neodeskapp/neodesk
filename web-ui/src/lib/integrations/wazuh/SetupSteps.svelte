<script lang="ts">
	import type { SetupStep } from '#lib/api/wazuh.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Status from '#lib/ui/Status.svelte';
	import { setupStepLabel } from './results.ts';

	let { steps }: { steps: SetupStep[] } = $props();
</script>

{#if steps.length}
	<ol>
		{#each steps as step, i (i)}
			{@const subject = setupStepLabel(step.what)}
			<li>
				<span class="side">{t(`wazuh.side_${step.target}`)}</span>
				<span>
					{subject.label ? t(subject.label) : step.what}
					{#if subject.name}<code>{subject.name}</code>{/if}
				</span>
				<Status tone={step.error ? 'danger' : 'good'} label={t(`wazuh.step_${step.done || 'failed'}`)} />
				{#if step.error}<p lang="en">{step.error}</p>{/if}
			</li>
		{/each}
	</ol>
{/if}

<style>
	ol {
		margin: 0;
		padding-inline-start: var(--space-5);
		overflow-wrap: anywhere;
	}
	li {
		margin-block: var(--space-2);
	}
	li > span {
		margin-inline-end: var(--space-2);
	}
	/* The side (API or indexer) is a column of its own, not part of the sentence */
	.side {
		display: inline-block;
		min-width: 6em;
		color: var(--text-muted);
	}
	p {
		margin: 0;
	}
</style>
