/**
 * Reset demo: forget the visitor's changes (store.ts keeps them under
 * STATE_KEY) and start over at the sign-in page. A module of its own with
 * no side effects, so the shell can import it in every build.
 */

import { base } from '#lib/nav.ts';
import { STATE_KEY } from './store.ts';

export function resetDemo(): void {
	try {
		localStorage.removeItem(STATE_KEY);
	} catch {
		/* storage blocked: the state was only in memory, and the reload drops it */
	}
	location.assign(`${base}/login`);
}
