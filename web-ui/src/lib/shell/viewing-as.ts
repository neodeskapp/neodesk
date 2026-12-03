/** Sign in as without a DOM: the time left as the banner writes it, whom it names, and the tab title. */

import { formatClock } from '#lib/i18n/format.ts';

/** Milliseconds as a running clock, "14:05", "0:09"; nothing left is "0:00" */
export function timeLeft(ms: number): string {
	return formatClock(Math.max(0, Math.ceil(ms / 1000)));
}

/** The tab title while viewing as someone: the prefix first, so it shows in a narrow tab */
export function viewingTitle(prefix: string, title: string): string {
	return `${prefix} - ${title}`;
}

/** The account viewed as the bar and the tab title name it: first and last name, else the username */
export function viewedName(user: { username?: string; displayName?: string } | null | undefined): string {
	return user?.displayName || user?.username || '';
}
