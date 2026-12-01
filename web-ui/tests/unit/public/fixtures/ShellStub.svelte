<!-- The console shell for tests: only what it wraps -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	let { children }: { children: Snippet } = $props();
</script>

<div data-shell>{@render children()}</div>
