/**
 * The one place the console formats dates, times, numbers, sizes, rates,
 * durations, money and lists for people (STANDARD.md sections 1, 2, 4, 5,
 * 6 and 9). The ESLint rule no-raw-format keeps Intl and toLocaleString
 * out of every other file.
 *
 * Three of the person's settings decide the output (prefs.svelte.ts):
 *   - Formats: the locale of date order, month names, digits and
 *     separators. Automatic is the first browser language with a region,
 *     else the default region of the console language (English is en-GB).
 *     The console language itself only decides the text.
 *   - Clock: 12 or 24 hours, passed to every time as hourCycle.
 *   - Time zone: the account's, else the browser's. A value shown in any
 *     other zone (timeZone, or zone: 'server') carries the zone's name.
 * The server writes the same text for the same reader (package
 * neodesk-server/humanize); tests compare both against
 * humanize/testdata/intl-vectors.json.
 */

import { i18n, t } from './i18n.svelte.ts';
import { formatPrefs } from './prefs.svelte.ts';
import { CURRENCY_CODES, MINOR_DIGITS } from '#lib/serverarea/currencies.ts';

/* ── The reader ─────────────────────────────────────────────────────── */

/**
 * The default Formats locale of each console language, as
 * neodesk-server/humanize/locales.json "languages" has them (a test keeps
 * both the same).
 */
export const LANGUAGE_FORMATS: Readonly<Record<string, string>> = {
	en: 'en-GB',
	de: 'de-DE',
	fr: 'fr-FR',
	es: 'es-ES',
	it: 'it-IT',
	pt: 'pt-PT',
	nl: 'nl-NL',
	pl: 'pl-PL',
	cs: 'cs-CZ',
	da: 'da-DK',
	nb: 'nb-NO',
	sv: 'sv-SE',
	fi: 'fi-FI',
	hu: 'hu-HU',
	ro: 'ro-RO',
	tr: 'tr-TR',
	uk: 'uk-UA',
	ar: 'ar-EG',
	hi: 'hi-IN',
	id: 'id-ID',
	th: 'th-TH',
	vi: 'vi-VN',
	ja: 'ja-JP',
	ko: 'ko-KR',
	zh: 'zh-CN',
	'zh-TW': 'zh-TW'
};

const supportedTags = new Map<string, boolean>();

/** Whether the browser formats for the tag (asked once per tag) */
function supported(tag: string): boolean {
	let ok = supportedTags.get(tag);
	if (ok === undefined) {
		try {
			ok = Intl.DateTimeFormat.supportedLocalesOf([tag]).length > 0;
		} catch {
			ok = false;
		}
		supportedTags.set(tag, ok);
	}
	return ok;
}

/** Whether a language tag names a region ("en-US", "zh-Hant-TW"; not "en", "zh-Hant") */
function hasRegion(tag: string): boolean {
	try {
		return !!new Intl.Locale(tag).region;
	} catch {
		return false;
	}
}

function browserLanguages(): readonly string[] {
	if (typeof navigator === 'undefined') return [];
	return navigator.languages?.length ? navigator.languages : navigator.language ? [navigator.language] : [];
}

/**
 * The Formats locale for a setting, the browser's languages and the
 * console language: the setting unless it is Automatic; else the first
 * browser language with a region; else the console language's default
 * region; else en-GB.
 */
export function resolveFormats(formats: string, languages: readonly string[], uiLanguage: string): string {
	if (formats && formats !== 'auto' && supported(formats)) return formats;
	for (const tag of languages) if (hasRegion(tag) && supported(tag)) return tag;
	const own = LANGUAGE_FORMATS[uiLanguage] ?? LANGUAGE_FORMATS[uiLanguage.split('-')[0] ?? ''];
	return own && supported(own) ? own : 'en-GB';
}

let resolved = { key: '', locale: 'en-GB' };

/** The reader's Formats locale now ("en-GB"); reading it subscribes to the settings */
export function formatLocale(): string {
	const languages = browserLanguages();
	void formatPrefs.browserLanguages;
	const key = `${formatPrefs.formats}|${i18n.lang}|${languages.join(',')}`;
	if (key !== resolved.key)
		resolved = { key, locale: resolveFormats(formatPrefs.formats, languages, i18n.lang) };
	return resolved.locale;
}

function hourCycle(): 'h12' | 'h23' | undefined {
	const clock = formatPrefs.clock;
	return clock === '12h' ? 'h12' : clock === '24h' ? 'h23' : undefined;
}

const zoneOk = new Map<string, boolean>();

/** Whether the browser knows the zone (an IANA name such as Europe/Berlin) */
export function knownZone(zone: string): boolean {
	let ok = zoneOk.get(zone);
	if (ok === undefined) {
		try {
			new Intl.DateTimeFormat('en', { timeZone: zone });
			ok = true;
		} catch {
			ok = false;
		}
		zoneOk.set(zone, ok);
	}
	return ok;
}

/** The browser's own time zone, '' when it doesn't say */
export function browserTimeZone(): string {
	try {
		return new Intl.DateTimeFormat().resolvedOptions().timeZone ?? '';
	} catch {
		return '';
	}
}

/** Where the reader's times are shown: the account's zone, else the browser's */
export function readerTimeZone(): string {
	const own = formatPrefs.timeZone;
	return own && knownZone(own) ? own : browserTimeZone() || 'UTC';
}

/** A value shown in another zone than the reader's */
export interface ZoneOptions {
	/** An IANA zone to show the value in */
	timeZone?: string;
	/** 'server': the server's time zone (SERVER_TIMEZONE) */
	zone?: 'server';
	/** Name the zone after the value ("03:00 Europe/Berlin"); true unless false */
	label?: boolean;
}

/** The zone of a value and the name to put after it ('' for the reader's own) */
function zoneOf(o: ZoneOptions): { zone: string; name: string } {
	const other = o.zone === 'server' ? formatPrefs.serverTimeZone : o.timeZone;
	if (!other || !knownZone(other)) return { zone: readerTimeZone(), name: '' };
	return { zone: other, name: o.label === false ? '' : other };
}

const withZone = (text: string, name: string) => (name ? `${text} ${name}` : text);

/* ── Dates ─────────────────────────────────────────────────────────── */

/** An API time: RFC 3339 with the time and a zone ("2026-12-02T14:03:05.123Z") */
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/i;
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
const MONTH = /^(\d{4})-(\d{2})$/;
const WALL_CLOCK = /^([01]\d|2[0-3]):([0-5]\d)$/;

/**
 * An instant to Date, or null when there is none. Text must be an API
 * time, RFC 3339 with a zone; text without a zone is not read, because a
 * browser would take it as local time. A number is milliseconds, as
 * Date.now() gives them. The API's null, '', 0 and times before 1971 are
 * none.
 */
export function parseDate(value: unknown): Date | null {
	if (value === null || value === undefined || value === '' || value === 0) return null;
	let date: Date;
	if (value instanceof Date) date = value;
	else if (typeof value === 'number') date = new Date(value);
	else {
		const text = String(value).trim();
		if (!RFC3339.test(text)) return null;
		date = new Date(text);
	}
	if (isNaN(date.getTime()) || date.getUTCFullYear() < 1971) return null;
	return date;
}

/* Building an Intl formatter is slow next to using one, and a long list
   formats thousands of values: keep one per locale and options. */
const dateFormats = new Map<string, Intl.DateTimeFormat>();

function dateFormat(locale: string, options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
	const key = `${locale}|${JSON.stringify(options)}`;
	let fmt = dateFormats.get(key);
	if (!fmt) {
		fmt = new Intl.DateTimeFormat(locale, options);
		dateFormats.set(key, fmt);
	}
	return fmt;
}

/** Options of the reader's clock: the hour cycle when Clock is not automatic */
function clockOptions(options: Intl.DateTimeFormatOptions): Intl.DateTimeFormatOptions {
	const cycle = hourCycle();
	return cycle ? { ...options, hourCycle: cycle } : options;
}

/** A calendar day "YYYY-MM-DD" as a Date at noon UTC, for formatting in UTC */
function calendarDay(value: unknown): Date | null {
	const m = typeof value === 'string' ? DAY.exec(value.trim()) : null;
	if (!m) return null;
	const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 12));
	return d.getUTCMonth() === Number(m[2]) - 1 ? d : null;
}

export interface DateOptions extends ZoneOptions {
	/** What no date shows; '-' unless given */
	empty?: string;
	/**
	 * formatDate only: 'long' is the long date of mails and PDF heads ("2
	 * December 2026"), 'full' adds the weekday ("Wednesday, 2 December
	 * 2026") for a heading that names one day
	 */
	style?: 'medium' | 'long' | 'full';
	/** A Formats locale for this value alone (the Formats picker's examples) */
	locale?: string;
}

export interface TimeOptions extends DateOptions {
	/** Seconds too, for logs and live views */
	seconds?: boolean;
}

/**
 * The date of an instant, or a calendar day "YYYY-MM-DD" as it is:
 * "2 Dec 2026" (en-GB), "Dec 2, 2026" (en-US), "02.12.2026" (de).
 */
export function formatDate(value: unknown, o: DateOptions = {}): string {
	const dateStyle = o.style ?? 'medium';
	const day = calendarDay(value);
	if (day) return dateFormat(o.locale ?? formatLocale(), { dateStyle, timeZone: 'UTC' }).format(day);
	const date = parseDate(value);
	if (!date) return o.empty ?? '-';
	const { zone, name } = zoneOf(o);
	return withZone(dateFormat(o.locale ?? formatLocale(), { dateStyle, timeZone: zone }).format(date), name);
}

/**
 * The label of a point on a chart's time axis: the time ("14:03",
 * "2:03 PM"), and the short weekday before it when the chart covers more
 * than one day ("Wed 14:03"). In the reader's zone and on their clock.
 */
export function formatAxisTime(value: unknown, o: { acrossDays?: boolean } = {}): string {
	const date = parseDate(value);
	if (!date) return '';
	const options: Intl.DateTimeFormatOptions = o.acrossDays
		? { weekday: 'short', hour: 'numeric', minute: '2-digit', timeZone: readerTimeZone() }
		: { timeStyle: 'short', timeZone: readerTimeZone() };
	return dateFormat(formatLocale(), clockOptions(options)).format(date);
}

/** Date and time: "2 Dec 2026, 14:03", "Dec 2, 2026, 2:03 PM" */
export function formatDateTime(value: unknown, o: TimeOptions = {}): string {
	const date = parseDate(value);
	if (!date) return o.empty ?? '-';
	const { zone, name } = zoneOf(o);
	const options = clockOptions({
		dateStyle: 'medium',
		timeStyle: o.seconds ? 'medium' : 'short',
		timeZone: zone
	});
	return withZone(dateFormat(o.locale ?? formatLocale(), options).format(date), name);
}

/**
 * The time of an instant, or a wall clock value "HH:MM" (quiet hours, a
 * maintenance start) as it is: "14:03", "2:03 PM". A wall clock value is
 * no instant, so a zone given only names it: formatTime('08:00',
 * { zone: 'server' }) is "08:00 Europe/Berlin".
 */
export function formatTime(value: unknown, o: TimeOptions = {}): string {
	const style = o.seconds ? 'medium' : 'short';
	const wall = typeof value === 'string' ? WALL_CLOCK.exec(value.trim()) : null;
	if (wall) {
		const { name } = zoneOf(o);
		const at = new Date(Date.UTC(2000, 0, 1, Number(wall[1]), Number(wall[2])));
		return withZone(
			dateFormat(o.locale ?? formatLocale(), clockOptions({ timeStyle: style, timeZone: 'UTC' })).format(at),
			name
		);
	}
	const date = parseDate(value);
	if (!date) return o.empty ?? '-';
	const { zone, name } = zoneOf(o);
	return withZone(
		dateFormat(o.locale ?? formatLocale(), clockOptions({ timeStyle: style, timeZone: zone })).format(date),
		name
	);
}

/** The month of an instant, or a month "YYYY-MM" as it is: "December 2026" */
export function formatMonth(value: unknown, o: DateOptions = {}): string {
	const m = typeof value === 'string' ? MONTH.exec(value.trim()) : null;
	if (m) {
		const at = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, 15));
		return dateFormat(o.locale ?? formatLocale(), { year: 'numeric', month: 'long', timeZone: 'UTC' }).format(
			at
		);
	}
	const date = parseDate(value);
	if (!date) return o.empty ?? '-';
	const { zone, name } = zoneOf(o);
	return withZone(
		dateFormat(o.locale ?? formatLocale(), { year: 'numeric', month: 'long', timeZone: zone }).format(date),
		name
	);
}

/**
 * The calendar day of an instant in the zone it is shown in, "2026-12-02":
 * the key to group by day, the value of a date input, "today" as a
 * minimum. The reader's zone unless timeZone or zone: 'server' say
 * another.
 */
export function dayKey(value: unknown, o: ZoneOptions = {}): string {
	const date = parseDate(value);
	if (!date) return '';
	const parts = dateFormat('en-US', {
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		timeZone: zoneOf(o).zone
	}).formatToParts(date);
	const part = (type: string) => parts.find((p) => p.type === type)?.value ?? '';
	return `${part('year')}-${part('month')}-${part('day')}`;
}

/**
 * An instant in a file name, to the second, on the server's clock
 * (SERVER_TIMEZONE), as export file names take their date:
 * "2026-12-02-12-04-05". '' for no time.
 */
export function fileStamp(value: unknown = new Date()): string {
	const date = parseDate(value);
	if (!date) return '';
	const parts = dateFormat('en-US', {
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit',
		hourCycle: 'h23',
		timeZone: zoneOf({ zone: 'server' }).zone
	}).formatToParts(date);
	const part = (type: string) => parts.find((p) => p.type === type)?.value ?? '00';
	return [part('year'), part('month'), part('day'), part('hour'), part('minute'), part('second')].join('-');
}

/**
 * The label of a day on a chart that counts per day: "2 Dec" (en-GB),
 * "Dec 2" (en-US); long: "Wednesday 2 December" for its tooltip. A
 * calendar day "YYYY-MM-DD" is shown as it is; an instant in the reader's
 * zone.
 */
export function formatAxisDay(value: unknown, o: { long?: boolean } = {}): string {
	const options: Intl.DateTimeFormatOptions = o.long
		? { weekday: 'long', month: 'long', day: 'numeric' }
		: { month: 'short', day: 'numeric' };
	const day = calendarDay(value);
	if (day) return dateFormat(formatLocale(), { ...options, timeZone: 'UTC' }).format(day);
	const date = parseDate(value);
	if (!date) return '';
	return dateFormat(formatLocale(), { ...options, timeZone: readerTimeZone() }).format(date);
}

/** A weekday's name, 0 for Sunday to 6 for Saturday: "Monday" (long) or "Mon" (short) */
export function formatWeekday(index: number, o: { short?: boolean } = {}): string {
	// 7 January 2024 was a Sunday
	const at = new Date(Date.UTC(2024, 0, 7 + (((index % 7) + 7) % 7), 12));
	return dateFormat(formatLocale(), { weekday: o.short ? 'short' : 'long', timeZone: 'UTC' }).format(at);
}

/** How far the zone's wall clock is ahead of UTC at an instant, in ms */
function zoneOffsetMs(at: number, zone: string): number {
	const parts = dateFormat('en-US', {
		timeZone: zone,
		hourCycle: 'h23',
		year: 'numeric',
		month: 'numeric',
		day: 'numeric',
		hour: 'numeric',
		minute: 'numeric',
		second: 'numeric'
	}).formatToParts(at);
	const n = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
	return (
		Date.UTC(n('year'), n('month') - 1, n('day'), n('hour'), n('minute'), n('second')) -
		Math.floor(at / 1000) * 1000
	);
}

/**
 * The instant a calendar day "YYYY-MM-DD" starts (or the given hour of it
 * starts) in the zone it is shown in: the reader's unless timeZone or
 * zone: 'server' say another. null for text that is no day.
 */
export function dayStart(day: string, o: ZoneOptions & { hour?: number } = {}): Date | null {
	const m = DAY.exec(String(day).trim());
	if (!m) return null;
	const zone = zoneOf(o).zone;
	const wall = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), o.hour ?? 0);
	let at = wall - zoneOffsetMs(wall, zone);
	// Across a change of the clock the offset at the result can differ
	const again = wall - zoneOffsetMs(at, zone);
	if (again !== at) at = again;
	return new Date(at);
}

/**
 * A date and time as a datetime-local field writes it ("2026-12-01T22:00"),
 * read as the wall clock in zone (the reader's when empty); null when the
 * text is no such time or the zone unknown. A time the clocks skip reads as
 * the hour after.
 */
export function wallClockInstant(local: string, zone = ''): number | null {
	const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(String(local).trim());
	const z = zone || readerTimeZone();
	if (!m || !knownZone(z)) return null;
	const [y, mo, d, h, mi] = m.slice(1).map(Number) as [number, number, number, number, number];
	const wall = Date.UTC(y, mo - 1, d, h, mi);
	if (Number.isNaN(wall)) return null;
	const first = wall - zoneOffsetMs(wall, z);
	return wall - zoneOffsetMs(first, z);
}

/** An instant as the wall clock in zone (the reader's when empty), the way a datetime-local field takes it */
export function wallClockText(at: number, zone = ''): string {
	const z = zone && knownZone(zone) ? zone : readerTimeZone();
	const parts = dateFormat('en-US', {
		timeZone: z,
		hourCycle: 'h23',
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit'
	}).formatToParts(at);
	const part = (type: string) => parts.find((p) => p.type === type)?.value ?? '00';
	return `${part('year').padStart(4, '0')}-${part('month')}-${part('day')}T${part('hour')}:${part('minute')}`;
}

/** The calendar day delta days after day ("2026-12-31", 1 is "2027-01-01") */
export function shiftDay(day: string, delta: number): string {
	const m = DAY.exec(String(day).trim());
	if (!m) return day;
	const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + delta));
	const pad = (n: number) => String(n).padStart(2, '0');
	return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

const relativeFormats = new Map<string, Intl.RelativeTimeFormat>();

/**
 * "just now", "5 minutes ago", "in 3 hours" ... up to a week either way,
 * then the date. Intl words it for the Formats locale, with its plural
 * forms ("vor 1 Tag", "vor 2 Tagen"), and in full words so it also ends a
 * sentence.
 */
export function formatRelative(
	value: unknown,
	o: { empty?: string; now?: number; locale?: string } = {}
): string {
	const date = parseDate(value);
	if (!date) return o.empty ?? '-';
	const ago = (o.now ?? Date.now()) - date.getTime();
	const seconds = Math.floor(Math.abs(ago) / 1000);
	const minutes = Math.floor(seconds / 60);
	const hours = Math.floor(minutes / 60);
	const days = Math.floor(hours / 24);
	if (seconds < 60) return t('time.just_now');
	if (days >= 7) return formatDate(date);
	const [count, unit]: [number, Intl.RelativeTimeFormatUnit] =
		minutes < 60 ? [minutes, 'minute'] : hours < 24 ? [hours, 'hour'] : [days, 'day'];
	const locale = o.locale ?? formatLocale();
	let fmt = relativeFormats.get(locale);
	if (!fmt) {
		fmt = new Intl.RelativeTimeFormat(locale, { style: 'long' });
		relativeFormats.set(locale, fmt);
	}
	return fmt.format(ago > 0 ? -count : count, unit);
}

/* ── Time zones ────────────────────────────────────────────────────── */

/** UTC offset of a zone at a time, "UTC+01:00" ("UTC" for UTC itself); '' for a name the browser doesn't know */
export function zoneOffset(zone: string, at: Date = new Date()): string {
	if (!zone || !knownZone(zone)) return '';
	const part = dateFormat('en-US', { timeZone: zone, timeZoneName: 'longOffset' })
		.formatToParts(at)
		.find((p) => p.type === 'timeZoneName');
	const offset = (part?.value ?? '').replace(/^GMT/, 'UTC');
	return offset === '' || offset === 'UTC+00:00' ? 'UTC' : offset;
}

/** Every IANA zone name the browser knows; a short list where it knows none */
function zoneNames(): string[] {
	let names: string[];
	try {
		names = Intl.supportedValuesOf('timeZone');
	} catch {
		names = [];
	}
	return names.length ? names : ['UTC', 'Europe/Berlin', 'Europe/London', 'America/New_York', 'Asia/Tokyo'];
}

export interface ZoneChoice {
	value: string;
	label: string;
}

/**
 * The time zones to pick from: every IANA name the browser knows and UTC,
 * plus `current` and `extra` when the browser lacks them. Names without a
 * region (UTC) first, then by name, so each region's zones are together.
 * Labels write the name with spaces ("America/New York") and, with
 * offsets, the offset now ("Europe/Berlin (UTC+01:00)"). `none` puts a
 * first choice with the value '' and that label.
 */
export function timeZones(
	o: { none?: string; current?: string; extra?: readonly string[]; offsets?: boolean; at?: Date } = {}
): ZoneChoice[] {
	const all = [...new Set([...zoneNames(), 'UTC', ...(o.extra ?? []), o.current ?? ''].filter(Boolean))];
	const plain = all.filter((z) => !z.includes('/')).sort();
	const regional = all.filter((z) => z.includes('/')).sort();
	const at = o.at ?? new Date();
	const choices = [...plain, ...regional].map((zone) => {
		const name = zone.replace(/_/g, ' ');
		const offset = o.offsets ? zoneOffset(zone, at) : '';
		return { value: zone, label: offset ? `${name} (${offset})` : name };
	});
	return o.none === undefined ? choices : [{ value: '', label: o.none }, ...choices];
}

/* ── Numbers ───────────────────────────────────────────────────────── */

const numberFormats = new Map<string, Intl.NumberFormat>();

function isBlank(value: unknown): boolean {
	return value === null || value === undefined || value === '';
}

function numberFormat(locale: string, options: Intl.NumberFormatOptions): Intl.NumberFormat {
	const key = `${locale}|${JSON.stringify(options)}`;
	let fmt = numberFormats.get(key);
	if (!fmt) {
		fmt = new Intl.NumberFormat(locale, options);
		numberFormats.set(key, fmt);
	}
	return fmt;
}

/** A number in the reader's format: "12,345.5" (en), "12.345,5" (de); '' for no number */
export function formatNumber(
	value: unknown,
	options: Intl.NumberFormatOptions & { locale?: string } = {}
): string {
	const n = Number(value);
	if (isBlank(value) || !Number.isFinite(n)) return '';
	const { locale, ...rest } = options;
	return numberFormat(locale ?? formatLocale(), rest).format(n);
}

/** Percent of 0..100 (fraction: value is 0..1): "62%" (en), "62 %" (de) */
export function formatPercent(value: unknown, options: { fraction?: boolean; digits?: number } = {}): string {
	const n = Number(value);
	if (isBlank(value) || !Number.isFinite(n)) return '';
	return formatNumber(options.fraction ? n : n / 100, {
		style: 'percent',
		maximumFractionDigits: options.digits ?? 0
	});
}

interface Step {
	unit: string;
	size: number;
	fraction: number;
	/** A fixed label after the number, not an Intl unit */
	fixed?: boolean;
}

/**
 * A value on a ladder of units: the largest unit whose rounded value stays
 * under 1000. The labels are Intl's units, or fixed text after a number in
 * the reader's format.
 */
function scale(value: unknown, ladder: readonly Step[]): string {
	const n = Number(value);
	if (isBlank(value) || !Number.isFinite(n) || n < 0) return '';
	let i = 0;
	while (i + 1 < ladder.length && n >= (ladder[i + 1]?.size ?? Infinity)) i++;
	for (;;) {
		const u = ladder[i] as Step;
		// The value as Intl rounds it (half away from zero on the decimal)
		const shown = Number(
			numberFormat('en', { maximumFractionDigits: u.fraction, useGrouping: false }).format(n / u.size)
		);
		if (shown >= 1000 && i + 1 < ladder.length) {
			i++;
			continue;
		}
		if (u.fixed) return `${formatNumber(n / u.size, { maximumFractionDigits: u.fraction })} ${u.unit}`;
		return formatNumber(n / u.size, {
			style: 'unit',
			unit: u.unit,
			unitDisplay: 'short',
			maximumFractionDigits: u.fraction
		});
	}
}

const SIZES: readonly Step[] = [
	{ unit: 'B', size: 1, fraction: 0, fixed: true },
	{ unit: 'kilobyte', size: 1e3, fraction: 0 },
	{ unit: 'megabyte', size: 1e6, fraction: 1 },
	{ unit: 'gigabyte', size: 1e9, fraction: 1 },
	{ unit: 'terabyte', size: 1e12, fraction: 1 },
	{ unit: 'petabyte', size: 1e15, fraction: 1 }
];
const BIT_RATES: readonly Step[] = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s'].map((unit, i) => ({
	unit,
	size: 1000 ** i,
	fraction: i < 2 ? 0 : 1,
	fixed: true
}));
const BYTE_RATES: readonly Step[] = ['B/s', 'kB/s', 'MB/s', 'GB/s'].map((unit, i) => ({
	unit,
	size: 1000 ** i,
	fraction: i < 2 ? 0 : 1,
	fixed: true
}));

/** Bytes in decimal units, no decimals for B and kB, one from MB up: "512 B", "742 kB", "1.5 GB" */
export function formatBytes(bytes: unknown): string {
	return scale(bytes, SIZES);
}

/** A network rate in bits per second: "850 kbit/s", "12.5 Mbit/s" */
export function formatBitRate(bitsPerSecond: unknown): string {
	return scale(bitsPerSecond, BIT_RATES);
}

/** A file transfer rate in bytes per second: "742 kB/s", "1.5 MB/s" */
export function formatByteRate(bytesPerSecond: unknown): string {
	return scale(bytesPerSecond, BYTE_RATES);
}

/** A short time in milliseconds, as a latency or a round trip: "42 ms" */
export function formatMilliseconds(ms: unknown): string {
	const n = Number(ms);
	if (isBlank(ms) || !Number.isFinite(n)) return '';
	return formatNumber(Math.round(n), { style: 'unit', unit: 'millisecond', unitDisplay: 'short' });
}

/** Frames per second: "30 fps" (a fixed label, Intl has no unit for it) */
export function formatFrameRate(fps: unknown): string {
	const n = Number(fps);
	if (isBlank(fps) || !Number.isFinite(n)) return '';
	return `${formatNumber(n, { maximumFractionDigits: 0 })} fps`;
}

/* ── Durations ─────────────────────────────────────────────────────── */

const unit = (n: number, name: string) =>
	formatNumber(n, { style: 'unit', unit: name, unitDisplay: 'short', maximumFractionDigits: 0 });

/**
 * Elapsed or remaining seconds as the largest unit and the next one when
 * it isn't zero: "2 hr 5 min", "3 days 4 hr", "2 days", "0 sec" (en);
 * "2 Std. 5 Min." (de). largest: 'hour' counts hours, not days ("36 hr").
 */
export function formatDuration(seconds: unknown, options: { largest?: 'hour' } = {}): string {
	const s = Math.round(Number(seconds));
	if (isBlank(seconds) || !Number.isFinite(s) || s < 0) return '';
	const sizes: [string, number][] = [
		['day', 86400],
		['hour', 3600],
		['minute', 60],
		['second', 1]
	];
	let rest = s;
	const parts = sizes
		.filter(([name]) => !(options.largest === 'hour' && name === 'day'))
		.map(([name, size]) => {
			const k = Math.floor(rest / size);
			rest -= k * size;
			return [name, k] as const;
		});
	const i = parts.findIndex(([, k]) => k > 0);
	const first = parts[i];
	if (!first) return unit(0, 'second');
	const next = parts[i + 1];
	return next && next[1] > 0
		? `${unit(first[1], first[0])} ${unit(next[1], next[0])}`
		: unit(first[1], first[0]);
}

/** A running clock (a call timer, a recording position): "1:02:03", "4:07" */
export function formatClock(seconds: unknown): string {
	const n = Math.floor(Number(seconds));
	if (isBlank(seconds) || !Number.isFinite(n) || n < 0) return '';
	const h = Math.floor(n / 3600);
	const m = Math.floor((n % 3600) / 60);
	const s = n % 60;
	const plain = (v: number) => formatNumber(v, { useGrouping: false });
	const two = (v: number) => formatNumber(v, { useGrouping: false, minimumIntegerDigits: 2 });
	return h > 0 ? `${plain(h)}:${two(m)}:${two(s)}` : `${plain(m)}:${two(s)}`;
}

/* ── Money ─────────────────────────────────────────────────────────── */

/** The minor digits of an ISO 4217 code (JPY 0, EUR 2, BHD 3); 2 for a code the table lacks */
export function minorDigits(currency: string): number {
	return MINOR_DIGITS[currency] ?? 2;
}

/**
 * An amount in minor units of currency (cents of EUR, yen of JPY) in the
 * reader's format: "€1,234.50" (en-GB), "1.234,50 €" (de), "¥1,235" for
 * JPY. digits are the currency's minor digits, the ISO 4217 table's
 * unless given (as the server's humanize.Money takes them).
 */
export function formatMoney(
	amountMinor: number | null | undefined,
	currency: string,
	digits = minorDigits(currency)
): string {
	const amount = (Number(amountMinor) || 0) / 10 ** digits;
	try {
		return formatNumber(amount, { style: 'currency', currency });
	} catch {
		return `${formatNumber(amount, { minimumFractionDigits: digits, maximumFractionDigits: digits })} ${currency}`;
	}
}

/** The decimal and grouping signs of the reader's number format */
function separators(): { decimal: string; group: string } {
	const parts = numberFormat(formatLocale(), {}).formatToParts(12345.6);
	return {
		decimal: parts.find((p) => p.type === 'decimal')?.value ?? '.',
		group: parts.find((p) => p.type === 'group')?.value ?? ','
	};
}

/** text with the characters a regular expression gives a meaning escaped */
const escapeRe = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * An amount a person typed in their own format ("1.234,50" in de, "1,234.50"
 * in en) as minor units of currency, without floats: null when it is not
 * an amount of 0 or more, or has more decimals than the currency ("12.5"
 * for JPY). The other common decimal sign counts too when it can't be
 * grouping ("12.50" in de is 12,50; "1.250" stays 1250). Empty text is null.
 */
export function parseMoney(text: string, currency: string): number | null {
	const { decimal, group } = separators();
	const s = String(text ?? '').replace(/[\s\u00a0\u202f]/g, '');
	if (!s) return null;
	let whole = s;
	let frac = '';
	const other = decimal === ',' ? '.' : ',';
	const at = s.lastIndexOf(decimal);
	if (at >= 0) {
		[whole, frac] = [s.slice(0, at), s.slice(at + 1)];
	} else if (
		s.indexOf(other) >= 0 &&
		s.indexOf(other) === s.lastIndexOf(other) &&
		!/^\d{3}$/.test(s.slice(s.indexOf(other) + 1))
	) {
		[whole, frac] = [s.slice(0, s.indexOf(other)), s.slice(s.indexOf(other) + 1)];
	}
	if ((at >= 0 || frac) && !/^\d+$/.test(frac)) return null;
	const grouped = group.trim() ? new RegExp(`^\\d{1,3}(?:${escapeRe(group)}\\d{3})+$`) : null;
	if (!/^\d+$/.test(whole) && !grouped?.test(whole)) return null;
	const digits = minorDigits(currency);
	if (frac.length > digits) return null;
	const minor = Number(whole.replace(/\D/g, '') + frac.padEnd(digits, '0'));
	return Number.isSafeInteger(minor) ? minor : null;
}

/** Minor units as the text of a money input in the reader's format, without grouping: "12,50" (de) */
export function moneyInput(amountMinor: number | null | undefined, currency: string): string {
	if (amountMinor === null || amountMinor === undefined || !Number.isFinite(Number(amountMinor))) return '';
	const digits = minorDigits(currency);
	return formatNumber(Number(amountMinor) / 10 ** digits, {
		useGrouping: false,
		minimumFractionDigits: digits,
		maximumFractionDigits: digits
	});
}

/** An example amount for the hint of a money input: "12.50", "1200" */
export function moneyExample(currency: string): string {
	return moneyInput(minorDigits(currency) === 0 ? 1200 : 1250 * 10 ** (minorDigits(currency) - 2), currency);
}

/** The currencies to offer: ISO 4217 codes with their names in the console language ("EUR (Euro)") */
export function currencyOptions(): { value: string; label: string }[] {
	const names = displayNames('currency');
	return CURRENCY_CODES.map((code) => {
		const name = names?.of(code);
		return { value: code, label: name && name !== code ? `${code} (${name})` : code };
	});
}

/* ── Lists and names ───────────────────────────────────────────────── */

const collators = new Map<string, Intl.Collator>();

/**
 * The collator that sorts text for people: in the console language (words
 * are text, so the language decides, not Formats) unless a language is
 * given, with numbers inside text in order ("PC2" before "PC10").
 */
export function collatorFor(
	language: string = i18n.lang,
	o: { numeric?: boolean } = { numeric: true }
): Intl.Collator {
	const key = `${language}|${o.numeric ? 1 : 0}`;
	let c = collators.get(key);
	if (!c) {
		try {
			c = new Intl.Collator(language || undefined, { numeric: !!o.numeric });
		} catch {
			c = new Intl.Collator(undefined, { numeric: !!o.numeric });
		}
		collators.set(key, c);
	}
	return c;
}

/** Compares text for sorting in the console language (collatorFor) */
export function compareText(a: string, b: string, o: { numeric?: boolean } = {}): number {
	return collatorFor(i18n.lang, { numeric: !!o.numeric }).compare(a, b);
}

const listFormats = new Map<string, Intl.ListFormat>();

/** Words as a list: "A, B and C" (and), or "A, B or C" with type 'or' */
export function formatList(items: readonly string[], options: { type?: 'and' | 'or' } = {}): string {
	const locale = formatLocale();
	const type = options.type === 'or' ? 'disjunction' : 'conjunction';
	const key = `${locale}|${type}`;
	let fmt = listFormats.get(key);
	if (!fmt) {
		fmt = new Intl.ListFormat(locale, { type, style: 'long' });
		listFormats.set(key, fmt);
	}
	return fmt.format(items);
}

const nameFormats = new Map<string, Intl.DisplayNames | null>();

/** Intl's names of languages, regions or currencies in the console language; null where the browser has none */
function displayNames(type: 'language' | 'currency'): Intl.DisplayNames | null {
	const key = `${i18n.lang}|${type}`;
	if (!nameFormats.has(key)) {
		let names: Intl.DisplayNames | null;
		try {
			names = new Intl.DisplayNames([i18n.lang, 'en'], { type });
		} catch {
			names = null;
		}
		nameFormats.set(key, names);
	}
	return nameFormats.get(key) ?? null;
}

/** A language's name in the console language ("Deutsch" is "German" for an English console), with a capital first letter; fallback when Intl has none */
export function languageName(code: string, fallback = ''): string {
	let name: string | undefined;
	try {
		name = displayNames('language')?.of(code);
	} catch {
		name = undefined;
	}
	if (!name || name === code) return fallback || code;
	return name.charAt(0).toLocaleUpperCase(i18n.lang || 'en') + name.slice(1);
}

const pluralRules = new Map<string, Intl.PluralRules>();

/**
 * The plural category of a count in a language: 'one', 'few', 'many' ...
 * Plural forms belong to the text, so the language decides, not Formats;
 * 'other' when the browser doesn't know the language.
 */
export function pluralRule(count: number, language: string): Intl.LDMLPluralRule {
	let rules = pluralRules.get(language);
	if (!rules) {
		try {
			rules = new Intl.PluralRules(language || 'en');
		} catch {
			rules = new Intl.PluralRules('en');
		}
		pluralRules.set(language, rules);
	}
	return Number.isFinite(count) ? rules.select(count) : 'other';
}

export interface FormatsChoice {
	value: string;
	label: string;
	/** A date and a number in the locale: "2 Dec 2026, 1,234.5" */
	example: string;
}

/** The instant the Formats choices show as their example */
const EXAMPLE_AT = Date.UTC(2026, 11, 2, 14, 3);

/**
 * The Formats locales to pick from, each named in the console language
 * ("English (United Kingdom)") with an example date and number written in
 * it, sorted by name.
 */
export function formatsChoices(tags: readonly string[]): FormatsChoice[] {
	const names = displayNames('language');
	const collator = new Intl.Collator(i18n.lang);
	return tags
		.filter(supported)
		.map((tag) => ({
			value: tag,
			label: names?.of(tag) ?? tag,
			example: formatsExample(tag)
		}))
		.sort((a, b) => collator.compare(a.label, b.label));
}

/** A date and time and a number written in a Formats locale, on the reader's clock and zone */
export function formatsExample(tag: string): string {
	return `${formatDateTime(EXAMPLE_AT, { locale: tag })}, ${formatNumber(1234.5, { locale: tag })}`;
}
