import type { HandleClientError } from '@sveltejs/kit/hooks';

/**
 * The demo build (ND_DEMO=1) answers the server's requests in the browser:
 * its server starts before the app does (lib/demo/install.ts). In every
 * other build __ND_DEMO__ is false and the import is left out.
 */

export const init = async (): Promise<void> => {
	if (__ND_DEMO__) await (await import('#lib/demo/install.ts')).installDemo();
};

/**
 * Whether the browser has started to leave the page: from beforeunload
 * until the page shows again. A beforeunload listener that keeps the page
 * (SvelteKit's, when a beforeNavigate callback cancels) calls it off.
 */
let leaving = false;
addEventListener('beforeunload', (e) => {
	leaving = true;
	setTimeout(() => {
		if (e.defaultPrevented) leaving = false;
	});
});
addEventListener('pageshow', () => {
	leaving = false;
});

/** The messages of a page's code that did not arrive, in Firefox, Chromium, Safari and Vite's CSS preload */
const codeDidNotLoad = /dynamically imported module|Importing a module script failed|Unable to preload CSS/;

/**
 * Logs what went wrong, as SvelteKit does without this hook, except the
 * code that did not arrive because the browser is leaving the page:
 * Firefox cancels the downloads of a page it leaves, and the page still
 * hears of the failed imports before it goes. Nothing is wrong then.
 */
export const handleError: HandleClientError = ({ kind, error }) => {
	if (kind !== 'unknown') return;
	if (leaving && error instanceof Error && codeDidNotLoad.test(error.message)) return;
	console.error(error);
};
