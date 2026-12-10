/**
 * The "Powered by NeoDesk" badge of the pages outside the console.
 *
 * A server in custom branding mode shows it at the bottom of every page a
 * customer sees. Whether it is shown is the server's answer, which
 * /console-boot.js puts on the page as `powered_by`; nothing here decides.
 * The two layouts of those pages (routes/(public), routes/(remote)) and the
 * app's error page draw it through PoweredBy.svelte, so a new page gets it
 * without anyone remembering.
 */

/** Where the badge links to */
export const POWERED_BY_URL = 'https://neode.sk';

/** The badge's size at its smallest, in CSS pixels (BRAND.md: 48 px high at least) */
export const POWERED_BY_HEIGHT = 48;
export const POWERED_BY_WIDTH = 188;

/**
 * Route ids under routes/(public) and routes/(remote) that carry no badge,
 * each with its reason. Every other page of the two groups carries it.
 */
export const NO_BADGE_ROUTES: Record<string, string> = {
	'/(remote)/remote/[deviceId]':
		'the viewer of a running session: a technician works in it, and it fills the window with the remote screen'
};

/** The server's answer: does this page carry the badge? */
export function poweredByShown(): boolean {
	if (typeof window === 'undefined') return false;
	const boot = (window as unknown as { __ND_BOOT__?: { powered_by?: unknown } }).__ND_BOOT__;
	return boot?.powered_by === true;
}

/** Whether the page at this route id carries the badge when the server says so */
export function routeCarriesBadge(routeId: string | null | undefined): boolean {
	return !(routeId && routeId in NO_BADGE_ROUTES);
}
