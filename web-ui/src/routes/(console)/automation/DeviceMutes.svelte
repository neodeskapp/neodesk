<!--
  The rules tab's list of rules muted for one device: rule, device, until
  when and who muted it, each with Unmute for people who may edit rules.
  Pauses of a whole rule show in its status instead. Nothing when there
  are no mutes.
-->
<script lang="ts">
	import { unmuteRule, type Snooze } from '#lib/api/automation.ts';
	import { formatDateTime } from '#lib/i18n/format.ts';
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import { deviceMutes } from '#lib/maintenance/rule-snooze.ts';
	import Button from '#lib/ui/Button.svelte';
	import ListRow from '#lib/ui/ListRow.svelte';
	import RowList from '#lib/ui/RowList.svelte';
	import { toast } from '#lib/ui/toasts.svelte.ts';
	import { ruleNameText } from '#lib/integrations/wazuh/alerts.ts';

	let { snoozes, canEdit, onchanged }: { snoozes: Snooze[]; canEdit: boolean; onchanged: () => void } =
		$props();

	const uid = $props.id();
	const mutes = $derived(deviceMutes(snoozes));
	let busy = $state<string | null>(null);

	async function unmute(m: Snooze) {
		busy = m.id;
		try {
			await unmuteRule(m.rule_id, m.device_id);
			toast.success(
				t('maintenance.rule_unmuted_toast', { name: ruleNameText(m.rule_name), device: m.device_id })
			);
		} catch (err) {
			toast.error(`${t('automation.rule_save_failed')} ${err instanceof Error ? err.message : ''}`.trim());
		} finally {
			busy = null;
			onchanged();
		}
	}

	function sub(m: Snooze): string {
		const time = formatDateTime(m.ends_at);
		return m.created_by
			? t('maintenance.rule_mute_until_by', { time, name: m.created_by })
			: t('maintenance.rule_mute_until', { time });
	}
</script>

{#if mutes.length}
	<section class="mutes" aria-labelledby="{uid}-title">
		<h2 class="mutes-title" id="{uid}-title">{t('maintenance.rule_mutes_title')}</h2>
		<RowList>
			{#each mutes as m (m.id)}
				<ListRow
					title={t('maintenance.rule_mute_row', {
						name: ruleNameText(m.rule_name) || m.rule_id,
						device: m.device_id
					})}
					sub={sub(m)}
				>
					{#snippet actions()}
						{#if canEdit}
							<Button size="sm" busy={busy === m.id} onclick={() => void unmute(m)}
								>{t('maintenance.rule_unmute')}</Button
							>
						{/if}
					{/snippet}
				</ListRow>
			{/each}
		</RowList>
	</section>
{/if}

<style>
	.mutes {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin-top: var(--space-4);
	}
	.mutes-title {
		margin: 0;
		font-size: var(--text-base);
	}
</style>
