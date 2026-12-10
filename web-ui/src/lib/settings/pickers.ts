/**
 * Options for the settings pickers (PATTERN.md rule 4) built from the
 * records the server lists: roles with their names and sentences in the
 * console's language, organizations, relay servers.
 */

import { roleLabel as nameOfRole } from '#lib/people/users.ts';
import { customRole } from '#lib/state/custom-roles.svelte.ts';
import type { PickOption } from '#lib/ui/settings/RecordPicker.svelte';

type T = (key: string, params?: Record<string, string | number>) => string;

function translated(t: T, key: string, fallback: string): string {
	const v = t(key);
	return v === key ? fallback : v;
}

/**
 * A role's name in the console's language (users.role_<name>), a custom
 * role's label, the stored name when there is none
 */
export function roleLabel(name: string, t: T): string {
	return nameOfRole(name, (key) => t(key));
}

/**
 * Roles as picker options, with the role's sentence as the hint where the
 * language has one; a custom role has its label and its description
 */
export function roleOptions(
	roles: readonly { name: string; custom?: boolean; label?: string; description?: string }[],
	t: T
): PickOption[] {
	return roles.map((r) => {
		if (r.custom || customRole(r.name)) {
			const known = customRole(r.name);
			const label = r.label?.trim() || known?.label || roleLabel(r.name, t);
			const hint = r.description?.trim() || known?.description || '';
			return { value: r.name, label, hint: hint || undefined };
		}
		const hint = translated(t, `users.role_desc_${r.name}`, '');
		return { value: r.name, label: roleLabel(r.name, t), hint: hint || undefined };
	});
}

/** Relay servers that a list can take with one click: their address, named by name and address */
export function relayOptions(
	relays: readonly { name?: string; address?: string }[]
): { value: string; label: string }[] {
	return relays
		.filter((r): r is { name?: string; address: string } => !!r.address && !!r.address.trim())
		.map((r) => ({
			value: r.address.trim(),
			label:
				r.name && r.name.trim() && r.name.trim() !== r.address.trim()
					? `${r.name.trim()} (${r.address.trim()})`
					: r.address.trim()
		}));
}
