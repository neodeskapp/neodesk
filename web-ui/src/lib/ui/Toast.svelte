<!--
  One toast (components.css "Toasts"): a rule on the start side in the
  type's colour, "Warning:" or "Error:" in words for those types, an
  optional title, the message as text, and a close button; with an action
  (Undo after a save) a button under the message that runs it and closes
  the toast. Shown by ToastHost; pages call toast.success() and the like.
  Time stops while the pointer or focus is on it. An undo action names its
  key (Ctrl+Z, Cmd+Z on a Mac), which ToastHost listens for. Screen
  readers hear the text through the announcer (toasts.svelte.ts); here the
  text is hidden from them and the close button names the message
  instead, so browse mode doesn't read it twice. The action button stays
  visible to them.
-->
<script lang="ts">
	import { tf } from '#lib/i18n/i18n.svelte.ts';
	import Button from './Button.svelte';
	import IconButton from './IconButton.svelte';
	import { dismiss, pause, resume, tonePrefix, type ToastItem } from './toasts.svelte.ts';

	let { toast }: { toast: ToastItem } = $props();

	const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

	function holdWhileUsed(node: HTMLElement) {
		const id = toast.id;
		const hold = () => pause(id);
		const release = (e: Event) => {
			if (e instanceof FocusEvent && node.contains(e.relatedTarget as Node | null)) return;
			if (e.type === 'pointerleave' && node.contains(document.activeElement)) return;
			resume(id);
		};
		node.addEventListener('pointerenter', hold);
		node.addEventListener('focusin', hold);
		node.addEventListener('pointerleave', release);
		node.addEventListener('focusout', release);
		return () => {
			node.removeEventListener('pointerenter', hold);
			node.removeEventListener('focusin', hold);
			node.removeEventListener('pointerleave', release);
			node.removeEventListener('focusout', release);
		};
	}
</script>

<div class={['toast', toast.type]} {@attach holdWhileUsed}>
	<div class="toast-content">
		{#if toast.title}<div class="toast-title" aria-hidden="true">{toast.title}</div>{/if}
		<div class="toast-message" aria-hidden="true">
			{#if tonePrefix(toast.type)}<strong class="toast-tone">{tonePrefix(toast.type)}:</strong>{/if}
			{toast.message}
		</div>
		{#if toast.action}
			{@const action = toast.action}
			<Button
				class="toast-action"
				variant="link"
				size="sm"
				aria-keyshortcuts={action.undo ? 'Control+Z Meta+Z' : undefined}
				onclick={() => {
					dismiss(toast.id);
					action.onclick();
				}}
				>{action.label}{#if action.undo}<span class="toast-key" aria-hidden="true"
						>{mac ? 'Cmd+Z' : 'Ctrl+Z'}</span
					>{/if}</Button
			>
		{/if}
	</div>
	<IconButton
		icon="close"
		label={`${tf('common.close', 'Close')}: ${toast.message}`}
		class="toast-close"
		onclick={() => dismiss(toast.id)}
	/>
</div>

<style>
	.toast-key {
		margin-inline-start: var(--space-2);
		color: var(--text-muted);
		font-size: var(--text-xs);
		font-weight: 400;
	}
	.toast {
		display: flex;
		align-items: flex-start;
		gap: var(--space-3);
		box-sizing: border-box;
		width: min(380px, calc(100vw - 2 * var(--space-4)));
		padding: var(--space-3);
		border: 1px solid var(--rule);
		border-inline-start: 3px solid var(--info);
		border-radius: var(--radius);
		background: var(--bg-float);
		box-shadow: var(--shadow-float);
		color: var(--text);
		pointer-events: auto;
	}
	.success {
		border-inline-start-color: var(--success);
	}
	.error {
		border-inline-start-color: var(--danger);
	}
	.warning {
		border-inline-start-color: var(--warning);
	}
	.toast-content {
		flex: 1;
		min-width: 0;
	}
	.toast-title {
		font-weight: 600;
		overflow-wrap: anywhere;
	}
	.toast-message {
		color: var(--text);
		overflow-wrap: anywhere;
	}
	.toast-content :global(.toast-action) {
		margin-top: var(--space-1);
		font-weight: 600;
	}
	@media (pointer: coarse) {
		.toast-content :global(.toast-action) {
			min-height: 44px;
		}
	}
	.toast-title + .toast-message {
		color: var(--text-muted);
	}
	/* The close button's glyph sits on the title's line */
	.toast > :global(.toast-close) {
		margin-block: -5px;
		margin-inline-end: -6px;
	}
	@media (max-width: 767px) {
		.toast {
			width: 100%;
		}
	}
</style>
