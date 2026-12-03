/**
 * How the signed-in person reads dates, times and numbers (account
 * profile, STANDARD.md section 1): Formats ("auto" or a locale such as
 * en-GB), Clock ("auto", "12h", "24h") and their time zone ('' for the
 * browser's), plus the server's time zone for the times it schedules.
 * The bootstrap answer fills them; Your account › Preferences changes
 * them. format.ts reads them, so a component that formats a value
 * re-renders when one changes.
 */

export type Clock = 'auto' | '12h' | '24h';

export const CLOCKS: readonly Clock[] = ['auto', '12h', '24h'];

class FormatPrefs {
	/** 'auto' or a Formats locale of humanize/locales.json */
	formats = $state('auto');
	clock = $state<Clock>('auto');
	/** The account's IANA zone, '' for the browser's */
	timeZone = $state('');
	/** SERVER_TIMEZONE, for the times the server schedules */
	serverTimeZone = $state('UTC');
	/** The Formats locales the server offers (bootstrap formats_locales) */
	offered = $state.raw<readonly string[]>([]);
	/** Counts the browser's language changes (navigator.languages is not reactive) */
	browserLanguages = $state(0);
}

export const formatPrefs = new FormatPrefs();

export interface FormatPrefsInput {
	formats?: string;
	clock?: string;
	timeZone?: string;
	serverTimeZone?: string;
	offered?: readonly string[];
}

/** Set what is given; an unknown clock is automatic */
export function setFormatPrefs(p: FormatPrefsInput): void {
	if (p.formats !== undefined) formatPrefs.formats = p.formats || 'auto';
	if (p.clock !== undefined)
		formatPrefs.clock = (CLOCKS as readonly string[]).includes(p.clock) ? (p.clock as Clock) : 'auto';
	if (p.timeZone !== undefined) formatPrefs.timeZone = p.timeZone;
	if (p.serverTimeZone !== undefined) formatPrefs.serverTimeZone = p.serverTimeZone || 'UTC';
	if (p.offered !== undefined) formatPrefs.offered = p.offered;
}

if (typeof window !== 'undefined') {
	window.addEventListener('languagechange', () => formatPrefs.browserLanguages++);
}
