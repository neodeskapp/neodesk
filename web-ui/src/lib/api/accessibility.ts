/** /api/accessibility: the signed-in account's own accessibility settings (console/routes/accessibility) */

import { request } from './client';

/**
 * The settings' names in the browser's copy (neodesk_accessibility_v2,
 * which the boot script reads before the first paint) and on the API.
 */
const API_NAMES = {
	reduceMotion: 'reduce_motion',
	moreContrast: 'more_contrast',
	underlineLinks: 'underline_links',
	readableFont: 'readable_font',
	noSingleKeyShortcuts: 'no_single_key_shortcuts',
	pauseLiveUpdates: 'pause_live_updates'
} as const;

/** The settings with the names the API takes */
export function toApiSettings(settings: object): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(settings))
		out[API_NAMES[key as keyof typeof API_NAMES] ?? key] = value;
	return out;
}

/** Settings the API answered (the bootstrap's, a save's) with the names of the browser's copy */
export function fromApiSettings(saved: unknown): unknown {
	if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return saved;
	const back = new Map(Object.entries(API_NAMES).map(([copy, api]) => [api as string, copy]));
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(saved)) out[back.get(key) ?? key] = value;
	return out;
}

/** Store the settings for the account; the server answers them as it keeps them */
export function saveAccessibility(settings: object): Promise<unknown> {
	return request('/api/accessibility', { method: 'PUT', body: toApiSettings(settings) });
}
