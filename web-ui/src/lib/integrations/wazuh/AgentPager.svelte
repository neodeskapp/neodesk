<script lang="ts">
	import { formatNumber } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Button from '#lib/ui/Button.svelte';
	let {
		offset,
		count,
		total,
		disabled = false,
		onpage
	}: {
		offset: number;
		count: number;
		total: number;
		disabled?: boolean;
		onpage: (direction: -1 | 1) => void;
	} = $props();
</script>

{#if total > count || offset > 0}
	<nav aria-label={t('wazuh_agents.pagination')}>
		<Button size="sm" disabled={disabled || offset === 0} onclick={() => onpage(-1)}
			>{t('wazuh_agents.previous')}</Button
		>
		<span aria-live="polite"
			>{t('wazuh_agents.page_range', {
				first: formatNumber(count ? offset + 1 : 0),
				last: formatNumber(offset + count),
				total: formatNumber(total)
			})}</span
		>
		<Button size="sm" disabled={disabled || offset + count >= total} onclick={() => onpage(1)}
			>{t('wazuh_agents.next')}</Button
		>
	</nav>
{/if}

<style>
	nav {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		padding-block: var(--space-2);
	}
</style>
