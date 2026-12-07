<script lang="ts">
	import { agentStates } from '#lib/api/wazuh.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Status from '#lib/ui/Status.svelte';

	let { status, gone = false }: { status: string; gone?: boolean } = $props();
	const key = $derived(gone ? 'gone' : (agentStates.find((state) => state === status) ?? 'unknown'));
	const tone = $derived(
		key === 'active' ? 'good' : key === 'disconnected' ? 'danger' : key === 'pending' ? 'waiting' : 'neutral'
	);
</script>

<Status {tone} label={t(`wazuh_agents.state_${key}`)} />
