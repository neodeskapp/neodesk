/**
 * The custom roles of the server: roles a super admin makes on the
 * Permissions page next to the built-in ones. Every role list of the
 * console shows them after the built-in roles, by their label; their
 * stable name (custom_<word>) is what role maps, API keys and accounts
 * store.
 *
 * The list comes from GET /api/panel/roles (listRoles fills it on every
 * read). That needs user.view: without it the list stays empty, the
 * account's own role reads as the label the bootstrap sent, and any other
 * custom role as its word (customRoleFallback).
 */

import { listRoles } from '#lib/api/roles.ts';
import { can, session } from '#lib/state/session.svelte.ts';

/** The stable names of custom roles start with this */
export const CUSTOM_ROLE_PREFIX = 'custom_';

export interface CustomRoleRef {
	name: string;
	label: string;
	description: string;
	/** What the role has: it has no built-in defaults */
	permissions: readonly string[];
}

class CustomRoles {
	list = $state.raw<readonly CustomRoleRef[]>([]);
	loaded = $state(false);
}

export const customRoles = new CustomRoles();

/** Whether a role name has the form of a custom role's; it doesn't say the role exists */
export function isCustomRoleName(name: string | null | undefined): boolean {
	return String(name ?? '').startsWith(CUSTOM_ROLE_PREFIX);
}

/** Takes the custom roles out of a role list as the server sends it, in its order (by label) */
export function setCustomRoles(
	roles: readonly {
		name: string;
		custom?: unknown;
		label?: unknown;
		description?: unknown;
		permissions?: readonly string[];
	}[]
): void {
	customRoles.list = roles
		.filter((r) => r.custom === true && isCustomRoleName(r.name))
		.map((r) => ({
			name: r.name,
			label: typeof r.label === 'string' && r.label.trim() ? r.label : customRoleFallback(r.name),
			description: typeof r.description === 'string' ? r.description : '',
			permissions: [...(r.permissions ?? [])]
		}));
	customRoles.loaded = true;
}

/** The custom role of that name, when the console knows it */
export function customRole(name: string | null | undefined): CustomRoleRef | undefined {
	return customRoles.list.find((r) => r.name === name);
}

/** The names of the custom roles, in the order the lists show them */
export function customRoleNames(list: readonly CustomRoleRef[] = customRoles.list): string[] {
	return list.map((r) => r.name);
}

/**
 * What a custom role is called when the console doesn't know its label
 * (the account can't list roles, or the role is gone): its word with
 * spaces, "custom_help_desk" as "Help desk". Any other name stays as it is.
 */
export function customRoleFallback(name: string): string {
	if (!isCustomRoleName(name)) return name;
	// The signed-in account's own role: the bootstrap names its label
	const own = session.user;
	if (own && own.role === name && own.role_label) return own.role_label;
	const words = name.slice(CUSTOM_ROLE_PREFIX.length).replace(/_/g, ' ').trim();
	return words ? words.charAt(0).toUpperCase() + words.slice(1) : name;
}

let pending: Promise<void> | null = null;

/**
 * Reads the custom roles once (again with force). It fails soft: without
 * user.view, or when the read fails, the lists keep the built-in roles.
 */
export function loadCustomRoles(force = false): Promise<void> {
	if (customRoles.loaded && !force) return Promise.resolve();
	if (!can('user.view')) return Promise.resolve();
	pending ??= listRoles()
		.then(() => undefined)
		.catch(() => undefined)
		.finally(() => {
			pending = null;
		});
	return pending;
}
