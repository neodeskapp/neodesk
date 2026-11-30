<!--
  Stands in for the console's terminal widget (lib/ui/Terminal.svelte) in
  tests of the viewer's terminal panel: shows its label, and nothing connects.
  disconnect() says so in the region.
-->
<script lang="ts">
	let { label }: { label?: string } = $props();
	let ended = $state(false);

	export function disconnect() {
		ended = true;
	}
	export function reconnect() {
		ended = false;
	}
</script>

<div role="region" aria-label={label ?? 'terminal'}>{ended ? 'disconnected' : 'terminal'}</div>
