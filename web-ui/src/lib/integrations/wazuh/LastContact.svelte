<script lang="ts">
	import { formatDateTime, formatRelative } from '#lib/i18n/format.ts';
	let { at }: { at: number } = $props();
</script>

{#if at}<time datetime={new Date(at).toISOString()} title={formatDateTime(at, { seconds: true })}
		>{formatRelative(at)}</time
	>{:else}—{/if}
