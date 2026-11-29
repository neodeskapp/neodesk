/**
 * Who has a profile picture, for avatars whose data carries none (chat
 * people, assignees, message senders, ticket assignees named by username):
 * account id → picture version, and username → account id, from
 * GET /api/users/avatars. Read when an avatar first asks and again when the
 * list is older than a minute, so a colleague's new picture shows up
 * without a reload.
 */

import { SvelteMap } from 'svelte/reactivity';
import { listAvatarEntries } from '#lib/api/audit.ts';

const MAX_AGE_MS = 60_000;

export const avatarDirectory = {
	versions: new SvelteMap<string, string>(),
	ids: new SvelteMap<string, string>()
};

let loadedAt = 0;
let loading = false;

/** Read the list when it has not been read for a minute; errors keep the old list */
export function refreshAvatarDirectory(now = Date.now()): void {
	if (loading || (loadedAt && now - loadedAt < MAX_AGE_MS)) return;
	loading = true;
	listAvatarEntries()
		.then((entries) => {
			avatarDirectory.versions.clear();
			avatarDirectory.ids.clear();
			for (const e of entries) {
				avatarDirectory.versions.set(e.id, e.version);
				if (e.username) avatarDirectory.ids.set(e.username, e.id);
			}
		})
		.catch(() => {})
		.finally(() => {
			loadedAt = Date.now();
			loading = false;
		});
}

/** Put one account's picture into the list at once (after your own upload or removal) */
export function setDirectoryVersion(id: string | number, version: string | null, username?: string): void {
	if (username) avatarDirectory.ids.set(username, String(id));
	if (version) avatarDirectory.versions.set(String(id), version);
	else avatarDirectory.versions.delete(String(id));
}

/** Forget the list (tests, sign-out) */
export function resetAvatarDirectory(): void {
	avatarDirectory.versions.clear();
	avatarDirectory.ids.clear();
	loadedAt = 0;
	loading = false;
}
