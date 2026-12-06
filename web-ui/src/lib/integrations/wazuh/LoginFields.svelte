<script lang="ts">
	import { t } from '#lib/i18n/i18n.svelte.ts';
	import Field from '#lib/ui/Field.svelte';
	import Input from '#lib/ui/Input.svelte';
	import type { Side } from './forms.ts';

	let {
		side,
		admin = false,
		user = $bindable(),
		password = $bindable(),
		userError,
		passwordError,
		stored = false,
		disabled = false
	}: {
		side: Side;
		admin?: boolean;
		user: string;
		password: string;
		userError?: string;
		passwordError?: string;
		stored?: boolean;
		disabled?: boolean;
	} = $props();
</script>

<Field label={t(admin ? `wazuh.${side}_admin_user` : `wazuh.${side}_user`)} error={userError}>
	{#snippet children(field)}
		<Input {...field} autocomplete="off" spellcheck={false} maxlength={64} bind:value={user} {disabled} />
	{/snippet}
</Field>
<Field
	label={t(admin ? `wazuh.${side}_admin_password` : `wazuh.${side}_password`)}
	hint={stored ? t('wazuh.password_set') : undefined}
	error={passwordError}
>
	{#snippet children(field)}
		<Input {...field} type="password" autocomplete="new-password" bind:value={password} {disabled} />
	{/snippet}
</Field>
