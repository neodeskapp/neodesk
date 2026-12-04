// Generates ../cldr.json (the locale data package humanize formats with)
// and ../locales.json (the Formats locales the console offers) from the
// CLDR JSON packages pinned in package.json.
//
//   cd neodesk-server/humanize/gen && npm ci && node gen.ts
//
// Node 22.18 or newer runs TypeScript as it is. Then run
// ../testdata/intl-vectors.ts and `go test ./humanize`.
//
// Patterns are taken from CLDR as ICU (and so a browser's Intl) uses them.
// Where Intl builds a pattern at run time (a 12-hour or 24-hour clock the
// locale doesn't use by default, the month and year), this script does the
// same matching over the locale's availableFormats as ICU's
// DateTimePatternGenerator, so Go only fills in finished patterns.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const nm = path.join(here, 'node_modules');
const out = path.join(here, '..');
// The CLDR packages are plain JSON of many shapes: read as untyped data.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;
const read = (p: string): Json => JSON.parse(fs.readFileSync(path.join(nm, p), 'utf8'));

// ICU 78.3 (Node 22) reports CLDR 48.0 but carries the 48.2 data: pin
// what matches it.
const CLDR_VERSION = '48.2.0';
for (const pkg of ['cldr-core', 'cldr-dates-full', 'cldr-numbers-full', 'cldr-units-full', 'cldr-misc-full', 'cldr-cal-buddhist-full', 'cldr-localenames-full']) {
	const v = read(`${pkg}/package.json`).version;
	if (v !== CLDR_VERSION) throw new Error(`${pkg} is ${v}, want ${CLDR_VERSION}: run npm ci`);
}

// The console languages and the Formats locales the console offers: each
// region variant of those languages that writes dates or numbers its own
// way, for the regions people pick most.
const LANGUAGES = ['en', 'de', 'fr', 'es', 'it', 'pt', 'nl', 'pl', 'cs', 'da', 'nb', 'sv', 'fi', 'hu', 'ro', 'tr', 'uk', 'ar', 'hi', 'id', 'th', 'vi', 'ja', 'ko', 'zh', 'zh-TW'];
const LOCALES = [
	'en-GB', 'en-US', 'en-CA', 'en-AU', 'en-NZ', 'en-IN', 'en-ZA', 'en-SG', 'en-CH', 'en-HK',
	'en-MY', 'en-NG', 'en-PK', 'en-AE', 'en-IL', 'en-SE',
	'de-DE', 'de-AT', 'de-CH', 'de-LI', 'de-IT',
	'fr-FR', 'fr-CA', 'fr-CH', 'fr-LU', 'fr-MA', 'fr-DZ', 'fr-TN',
	'es-ES', 'es-MX', 'es-AR', 'es-CO', 'es-CL', 'es-PE', 'es-US', 'es-VE', 'es-UY', 'es-CR', 'es-PR',
	'it-IT', 'it-CH',
	'pt-PT', 'pt-BR', 'pt-AO', 'pt-MZ',
	'nl-NL',
	'pl-PL', 'cs-CZ', 'da-DK', 'nb-NO',
	'sv-SE', 'sv-FI', 'fi-FI', 'hu-HU',
	'ro-RO', 'ro-MD', 'tr-TR', 'uk-UA',
	'ar-SA', 'ar-EG', 'ar-AE', 'ar-MA', 'ar-DZ', 'ar-JO', 'ar-LB', 'ar-LY',
	'hi-IN', 'id-ID', 'th-TH', 'vi-VN', 'ja-JP', 'ko-KR',
	'zh-CN', 'zh-TW', 'zh-HK', 'zh-SG', 'zh-MO'
];
// Not offered: English in Germany, Austria, the Netherlands, Belgium,
// Denmark and Finland. ICU formats their money and 12-hour times from data
// that isn't in cldr-json, so they can't match Intl; their readers get
// en-GB.
//
// Regions that format exactly like an offered locale: Automatic resolves
// them to it. The script checks that they still do.
const ALIASES: Record<string, string> = {
	'en-IE': 'en-GB', 'en-PH': 'en-US', 'de-LU': 'de-DE', 'de-BE': 'de-DE', 'fr-BE': 'fr-FR', 'fr-SN': 'fr-FR',
	'nl-BE': 'nl-NL', 'ar-TN': 'ar-DZ', 'ar-KW': 'ar-SA', 'ar-QA': 'ar-SA', 'ar-IQ': 'ar-JO', 'ar-OM': 'ar-SA', 'ar-BH': 'ar-SA'
};
// A language's region when nothing names one (STANDARD.md section 1);
// the others take CLDR's likely region.
const DEFAULT_REGION: Record<string, string> = { en: 'en-GB', pt: 'pt-PT', zh: 'zh-CN', 'zh-TW': 'zh-TW' };

const likely = read('cldr-core/supplemental/likelySubtags.json').supplemental.likelySubtags;
const calPrefs = read('cldr-core/supplemental/calendarPreferenceData.json').supplemental.calendarPreferenceData;
const numberingSystems = read('cldr-core/supplemental/numberingSystems.json').supplemental.numberingSystems;
const pluralRules = read('cldr-core/supplemental/plurals.json').supplemental['plurals-type-cardinal'];
const dayPeriodRules = read('cldr-core/supplemental/dayPeriods.json').supplemental.dayPeriodRuleSet;
const currencyData = read('cldr-core/supplemental/currencyData.json').supplemental.currencyData;
const dateDirs = new Set<string>(fs.readdirSync(path.join(nm, 'cldr-dates-full/main')));

/* ── Locale tags ─────────────────────────────────────────────────── */

interface Subtags {
	l: string;
	s: string | undefined;
	r: string | undefined;
}

function split(tag: string): Subtags {
	const [l = '', ...rest] = tag.split('-');
	return { l, s: rest.find((x) => /^[A-Z][a-z]{3}$/.test(x)), r: rest.find((x) => /^([A-Z]{2}|\d{3})$/.test(x)) };
}

function maximize(tag: string): Subtags {
	const t = split(tag);
	const m = likely[tag] ?? (t.r && likely[`${t.l}-${t.r}`]) ?? (t.s && likely[`${t.l}-${t.s}`]) ?? likely[t.l];
	const ml = split(m);
	return { l: t.l, s: t.s ?? ml.s, r: t.r ?? ml.r };
}

// The CLDR folder that holds a tag's data, the way ICU looks it up.
function cldrDir(tag: string): string {
	const { l, s, r } = maximize(tag);
	for (const c of [tag, `${l}-${s}-${r}`, `${l}-${r}`]) if (dateDirs.has(c)) return c;
	if (dateDirs.has(`${l}-${s}`) && maximize(`${l}-${s}`).r === r) return `${l}-${s}`;
	const lm = maximize(l);
	if (lm.s === s && lm.r === r) return l;
	throw new Error(`no CLDR data for ${tag}`);
}

/* ── Date patterns ───────────────────────────────────────────────── */

// A pattern as fields ({f: 'y', n: 1}) and literals ({raw: "'at' "}).
interface Field {
	f: string;
	n: number;
}
type Token = Field | { raw: string };
type Skeleton = Map<string, Field>;
type Calendar = Json;

const isField = (t: Token): t is Field => 'f' in t;

function tokens(p: string): Token[] {
	const toks: Token[] = [];
	let i = 0;
	while (i < p.length) {
		const c = p.charAt(i);
		if (/[A-Za-z]/.test(c)) {
			let j = i;
			while (p[j] === c) j++;
			toks.push({ f: c, n: j - i });
			i = j;
			continue;
		}
		let j = i;
		while (j < p.length && !/[A-Za-z]/.test(p.charAt(j))) {
			if (p[j] === "'") {
				j++;
				while (j < p.length && p[j] !== "'") j++;
			}
			j++;
		}
		toks.push({ raw: p.slice(i, j) });
		i = j;
	}
	return toks;
}

const untokens = (toks: Token[]): string => toks.map((t) => (isField(t) ? t.f.repeat(t.n) : t.raw)).join('');

const FIELD: Record<string, string> = {
	G: 'era', y: 'year', Y: 'year', u: 'year', r: 'year', M: 'month', L: 'month', d: 'day',
	E: 'weekday', c: 'weekday', e: 'weekday', a: 'dayperiod', b: 'dayperiod', B: 'dayperiod',
	h: 'hour', H: 'hour', K: 'hour', k: 'hour', m: 'minute', s: 'second',
	z: 'zone', v: 'zone', Z: 'zone', O: 'zone', V: 'zone'
};
const DATE_TYPES = new Set(['era', 'year', 'month', 'day', 'weekday']);

const numeric = (x: Field): boolean => (FIELD[x.f] === 'month' || FIELD[x.f] === 'weekday' ? x.n < 3 : FIELD[x.f] !== 'era' && FIELD[x.f] !== 'dayperiod');

// Subtype as ICU's DateTimePatternGenerator tells fields apart: text and
// number months differ a lot, h/H/K/k and a/b/B a little.
function subtype(x: Field): string | undefined {
	const t = FIELD[x.f];
	if (t === 'month') return x.n >= 3 ? 'text' : 'num';
	if (t === 'hour' || t === 'dayperiod') return x.f;
	return t;
}

// The skeleton of a pattern or availableFormats key: one entry per field
// type. A 12-hour field without a day period gets the implicit "a", as
// ICU adds it.
function skeleton(p: string): Skeleton {
	const m: Skeleton = new Map();
	for (const t of tokens(p)) {
		const type = isField(t) ? FIELD[t.f] : undefined;
		if (isField(t) && type && !m.has(type)) m.set(type, { f: t.f, n: t.n });
	}
	const h = m.get('hour');
	if (h && (h.f === 'h' || h.f === 'K') && !m.has('dayperiod')) m.set('dayperiod', { f: 'a', n: 1 });
	return m;
}

function distance(req: Skeleton, cand: Skeleton): number {
	let d = 0;
	for (const [type, r] of req) {
		const c = cand.get(type);
		if (!c) d += 0x1000;
		else if (subtype(r) !== subtype(c)) d += type === 'hour' || type === 'dayperiod' ? 0x10 : 0x100;
		else d += Math.abs(r.n - c.n);
	}
	for (const type of cand.keys()) if (!req.has(type)) d += 0x10000;
	return d;
}

// ICU adjustFieldTypes with UDATPG_MATCH_HOUR_FIELD_LENGTH (what V8 asks
// for): a field takes the requested length when the matched key's length
// differs from it and both are numbers or both text; minutes and seconds
// keep the pattern's length.
function adjust(pattern: string, req: Skeleton, key: Skeleton): string {
	return untokens(
		tokens(pattern).map((t): Token => {
			if (!isField(t)) return t;
			const type = FIELD[t.f] ?? '';
			const r = req.get(type);
			const k = key.get(type);
			if (!r || !k || type === 'minute' || type === 'second' || type === 'dayperiod') return t;
			if (k.n === r.n || numeric(r) !== numeric(t)) return t;
			return { f: t.f, n: r.n };
		})
	);
}

// The patterns ICU's DateTimePatternGenerator chooses from: the locale's
// date and time style patterns, then its availableFormats, which replace a
// style pattern with the same skeleton.
interface Candidate {
	key: Skeleton;
	pattern: string;
}

function candidates(cal: Calendar): Candidate[] {
	const byCanon = new Map<string, Candidate>();
	const add = (skel: Skeleton, pattern: string) => byCanon.set(canon(skel), { key: skel, pattern });
	for (const p of [...Object.values(cal.dateFormats), ...Object.values(cal.timeFormats)]) {
		if (typeof p === 'string') add(skeleton(p), p);
	}
	for (const [key, pattern] of Object.entries<string>(cal.dateTimeFormats.availableFormats)) {
		if (!key.includes('-')) add(skeleton(key), pattern); // not -alt-ascii, -count-*
	}
	return [...byCanon.values()];
}

const canon = (skel: Skeleton): string => [...skel.values()].map((x) => x.f.repeat(x.n)).sort().join('');

function bestOne(req: Skeleton, cal: Calendar): string {
	let best: Candidate | null = null;
	let bestD = Infinity;
	for (const c of candidates(cal)) {
		const d = distance(req, c.key);
		if (d < bestD) {
			bestD = d;
			best = c;
		}
	}
	if (!best || bestD >= 0x1000) throw new Error(`no pattern matches ${canon(req)}`);
	return adjust(best.pattern, req, best.key);
}

// ICU getBestPattern for a skeleton with date and time fields: each half
// matched alone, joined with the dateTimeFormat its month width selects.
function bestPattern(req: Skeleton, cal: Calendar): string {
	const date = new Map([...req].filter(([t]) => DATE_TYPES.has(t)));
	const time = new Map([...req].filter(([t]) => !DATE_TYPES.has(t)));
	if (!date.size) return bestOne(time, cal);
	if (!time.size) return bestOne(date, cal);
	const month = date.get('month')?.n ?? 0;
	const style = month === 4 ? (date.has('weekday') ? 'full' : 'long') : month === 3 ? 'medium' : 'short';
	return glue(dateTimeGlue(cal, style), bestOne(date, cal), bestOne(time, cal));
}

// ICU joins a date and a time with the "atTime" form of dateTimeFormat.
const dateTimeGlue = (cal: Calendar, style: string): string => cal['dateTimeFormats-atTime']?.standard?.[style] ?? cal.dateTimeFormats[style];

const glue = (g: string, date: string, time: string): string => g.replace('{1}', date).replace('{0}', time);

const HOUR_CYCLES: Record<string, string> = { h: 'h12', H: 'h23', K: 'h11', k: 'h24' };

function hourCycleOf(pattern: string): string | null {
	const h = tokens(pattern).find((t): t is Field => isField(t) && FIELD[t.f] === 'hour');
	return h ? (HOUR_CYCLES[h.f] ?? null) : null;
}

// What V8 does for timeStyle with an hourCycle option the locale's pattern
// doesn't use: take the pattern's skeleton, switch its hour field, let the
// pattern generator find the pattern, then force the hour character.
function withHourCycle(pattern: string, hc: 'h12' | 'h23', cal: Calendar): string {
	if (hourCycleOf(pattern) === hc) return pattern;
	const req = skeleton(pattern);
	const hour = req.get('hour');
	if (!hour) throw new Error(`no hour in ${pattern}`);
	req.set('hour', { f: hc === 'h12' ? 'h' : 'H', n: hour.n });
	if (hc === 'h23') req.delete('dayperiod');
	else if (!req.has('dayperiod')) req.set('dayperiod', { f: 'a', n: 1 });
	const best = bestPattern(req, cal);
	return untokens(tokens(best).map((t): Token => (isField(t) && FIELD[t.f] === 'hour' ? { f: hc === 'h12' ? 'h' : 'H', n: t.n } : t)));
}

/* ── One locale ──────────────────────────────────────────────────── */

const activeCurrencies = new Set<string>();
for (const list of Object.values<Json[]>(currencyData.region)) {
	for (const entry of list) {
		for (const [code, info] of Object.entries<Json>(entry)) {
			if (!info._to && info._tender !== 'false') activeCurrencies.add(code);
		}
	}
}

function pluralKey(dir: string, l: string, r: string | undefined): string {
	for (const k of [dir, `${l}-${r}`, l]) if (pluralRules[k]) return k;
	throw new Error(`no plural rules for ${dir}`);
}

function stripSamples(rules: Record<string, string>): Record<string, string> {
	const outRules: Record<string, string> = {};
	for (const [k, v] of Object.entries(rules)) {
		const cat = k.replace('pluralRule-count-', '');
		const rule = (v.split('@')[0] ?? '').trim();
		if (cat !== 'other') outRules[cat] = rule;
	}
	return outRules;
}

// The flexible day period ("B") of each hour, with ICU's fallbacks: no
// name, am or pm falls back to the plain day period ("a"), shown as "".
interface Flexible {
	hours: string[];
	noon: string;
}

function flexibleDayPeriods(l: string, names: Record<string, string>): Flexible | null {
	const rules = dayPeriodRules[l];
	if (!rules) return null;
	const minutes = (s: string): number => {
		const [h = 0, m = 0] = s.split(':').map(Number);
		return h * 60 + m;
	};
	const hours: string[] = [];
	for (let h = 0; h < 24; h++) {
		let name = '';
		for (const [period, rule] of Object.entries<Json>(rules)) {
			if (rule._at) continue;
			const from = minutes(rule._from) / 60;
			const before = minutes(rule._before) / 60;
			const inside = from < before ? h >= from && h < before : h >= from || h < before;
			if (inside) name = period === 'am' || period === 'pm' ? '' : names[period] ?? '';
		}
		hours.push(name);
	}
	return { hours, noon: rules.noon ? names.noon ?? '' : '' };
}

interface LocaleData {
	cldr: string;
	calendar: string;
	patterns: Record<string, string | Record<string, string>>;
	months: Record<string, string[]>;
	am: string;
	pm: string;
	eras?: string[];
	flexible?: Flexible;
	number?: Record<string, string | number>;
	symbols?: Record<string, string>;
	currencyFormats?: Record<string, { pattern: string; decimal: string; group: string }>;
	units?: Record<string, Record<string, string>>;
	list?: Record<string, string>;
	plural?: string;
}

function locale(tag: string): LocaleData {
	const dir = cldrDir(tag);
	const { l, r } = maximize(tag);
	const calendar: string = (calPrefs[r ?? '001'] ?? calPrefs['001'])[0];
	if (calendar !== 'gregorian' && calendar !== 'buddhist') throw new Error(`${tag}: calendar ${calendar} not supported`);
	const calFile = calendar === 'gregorian' ? `cldr-dates-full/main/${dir}/ca-gregorian.json` : `cldr-cal-buddhist-full/main/${dir}/ca-buddhist.json`;
	const cal = read(calFile).main[dir].dates.calendars[calendar];

	const date: string = cal.dateFormats.medium;
	const time: string = cal.timeFormats.short;
	const timeSec: string = cal.timeFormats.medium;
	const dateTime = glue(dateTimeGlue(cal, 'medium'), date, time);
	const patterns = {
		date,
		longDate: cal.dateFormats.long,
		month: bestPattern(skeleton('yMMMM'), cal),
		time: { auto: time, h12: withHourCycle(time, 'h12', cal), h23: withHourCycle(time, 'h23', cal) },
		timeSec: { auto: timeSec, h12: withHourCycle(timeSec, 'h12', cal), h23: withHourCycle(timeSec, 'h23', cal) },
		dateTime: { auto: dateTime, h12: withHourCycle(dateTime, 'h12', cal), h23: withHourCycle(dateTime, 'h23', cal) }
	};
	const all = [patterns.date, patterns.longDate, patterns.month, ...Object.values(patterns.time), ...Object.values(patterns.timeSec), ...Object.values(patterns.dateTime)];
	const used = new Set(all.flatMap((p) => tokens(p).filter(isField).map((t) => (t.n >= 3 && 'ML'.includes(t.f) ? t.f + t.n : t.f))));
	for (const f of used) {
		if (!/^(G|y|d|h|H|K|k|m|s|a|B|M|L|M3|M4|L3|L4)$/.test(f)) throw new Error(`${tag}: pattern field ${f} not supported`);
	}

	const months: Record<string, string[]> = {};
	for (const [f, ctx] of [['M', 'format'], ['L', 'stand-alone']] as const) {
		for (const [n, width] of [[3, 'abbreviated'], [4, 'wide']] as const) {
			if (used.has(f + n)) months[f + n] = Object.values<string>(cal.months[ctx][width]);
		}
	}
	const dp = cal.dayPeriods.format.abbreviated;
	const data: LocaleData = { cldr: dir, calendar, patterns, months, am: dp.am, pm: dp.pm };
	if (used.has('G')) data.eras = Object.values<string>(cal.eras.eraAbbr);
	if (used.has('B')) {
		const flexible = flexibleDayPeriods(l, dp);
		if (flexible) data.flexible = flexible;
	}

	const numbers = read(`cldr-numbers-full/main/${dir}/numbers.json`).main[dir].numbers;
	const ns = numbers.defaultNumberingSystem;
	const sym = numbers[`symbols-numberSystem-${ns}`];
	const cur = numbers[`currencyFormats-numberSystem-${ns}`];
	for (const side of ['beforeCurrency', 'afterCurrency'] as const) {
		const s = cur.currencySpacing[side];
		if (s.currencyMatch !== '[[:^S:]&[:^Z:]]' || s.surroundingMatch !== '[:digit:]' || s.insertBetween !== ' ') {
			throw new Error(`${tag}: currency spacing ${JSON.stringify(s)} not supported`);
		}
	}
	const number: Record<string, string | number> = {
		digits: numberingSystems[ns]._digits,
		decimal: sym.decimal,
		group: sym.group,
		minus: sym.minusSign,
		percentSign: sym.percentSign,
		minGrouping: Number(numbers.minimumGroupingDigits),
		pattern: numbers[`decimalFormats-numberSystem-${ns}`].standard,
		percent: numbers[`percentFormats-numberSystem-${ns}`].standard,
		currency: cur.standard
	};
	if (sym.currencyDecimal) number.currencyDecimal = sym.currencyDecimal;
	if (sym.currencyGroup) number.currencyGroup = sym.currencyGroup;
	data.number = number;

	const currencies = read(`cldr-numbers-full/main/${dir}/currencies.json`).main[dir].numbers.currencies;
	const symbols: Record<string, string> = {};
	const currencyFormats: NonNullable<LocaleData['currencyFormats']> = {};
	data.symbols = symbols;
	data.currencyFormats = currencyFormats;
	for (const code of [...activeCurrencies].sort()) {
		const c = currencies[code];
		if (!c) continue;
		if (c.symbol && c.symbol !== code) symbols[code] = c.symbol;
		if (c.pattern) {
			// A currency's own pattern comes with its own separators. cldr-json
			// leaves them out; ICU has those of the base language (en-150's
			// EUR is written "€1,234.50" as in en, tr's TRY as in tr).
			const base = read(`cldr-numbers-full/main/${l}/numbers.json`).main[l].numbers;
			const baseSym = base[`symbols-numberSystem-${base.defaultNumberingSystem}`];
			currencyFormats[code] = { pattern: c.pattern, decimal: c.decimal ?? baseSym.decimal, group: c.group ?? baseSym.group };
		}
	}
	if (!Object.keys(currencyFormats).length) delete data.currencyFormats;

	const units = read(`cldr-units-full/main/${dir}/units.json`).main[dir].units.short;
	const unitData: Record<string, Record<string, string>> = {};
	data.units = unitData;
	for (const [name, key] of [
		['kilobyte', 'digital-kilobyte'], ['megabyte', 'digital-megabyte'], ['gigabyte', 'digital-gigabyte'], ['terabyte', 'digital-terabyte'],
		['day', 'duration-day'], ['hour', 'duration-hour'], ['minute', 'duration-minute'], ['second', 'duration-second'],
		['millisecond', 'duration-millisecond']
	] as const) {
		const u: Record<string, string> = {};
		for (const [k, v] of Object.entries<string>(units[key])) if (k.startsWith('unitPattern-count-')) u[k.slice('unitPattern-count-'.length)] = v;
		unitData[name] = u;
	}

	data.list = read(`cldr-misc-full/main/${dir}/listPatterns.json`).main[dir].listPatterns['listPattern-type-standard'];
	data.plural = pluralKey(dir, l, r);
	return data;
}

/* ── Output ──────────────────────────────────────────────────────── */

const locales: Record<string, LocaleData> = {};
const plurals: Record<string, Record<string, string>> = {};
for (const tag of LOCALES) {
	const data = locale(tag);
	const key = data.plural ?? '';
	plurals[key] = stripSamples(pluralRules[key]);
	locales[tag] = data;
}

// A locale that formats exactly like another one is not worth a place in
// the list: say so.
const sameAs = (data: LocaleData | undefined): string => {
	if (!data) return '';
	// eslint-disable-next-line @typescript-eslint/no-unused-vars
	const { cldr, ...rest } = data;
	return JSON.stringify(rest);
};
const seen = new Map<string, string>();
for (const [tag, data] of Object.entries(locales)) {
	const key = sameAs(data);
	// ar-EG is Arabic's default region, so it stays although it formats
	// like ar-SA.
	if (seen.has(key) && tag !== 'ar-EG') throw new Error(`${tag} formats like ${seen.get(key)}: move it to ALIASES`);
	seen.set(key, tag);
}
for (const [alias, tag] of Object.entries(ALIASES)) {
	if (sameAs(locale(alias)) !== sameAs(locales[tag])) throw new Error(`${alias} no longer formats like ${tag}`);
}

const languages: Record<string, string> = {};
for (const lang of LANGUAGES) {
	const def = DEFAULT_REGION[lang] ?? (() => {
		const m = maximize(lang);
		return `${m.l}-${m.r}`;
	})();
	if (!locales[def]) throw new Error(`default ${def} of ${lang} is not in LOCALES`);
	languages[lang] = def;
}
for (const tag of LOCALES) {
	const l = tag.split('-')[0] ?? '';
	if (!LANGUAGES.includes(l)) throw new Error(`${tag}: ${l} is not a console language`);
}

const ordered = <T>(obj: Record<string, T>): Record<string, T> => Object.fromEntries(Object.keys(obj).sort().map((k) => [k, obj[k] as T]));
const lines = [
	'{',
	`"cldr": ${JSON.stringify(CLDR_VERSION)},`,
	`"plurals": ${JSON.stringify(ordered(plurals))},`,
	'"locales": {',
	Object.entries(locales).map(([tag, data]) => `${JSON.stringify(tag)}: ${JSON.stringify(data)}`).join(',\n'),
	'}',
	'}',
	''
];
fs.writeFileSync(path.join(out, 'cldr.json'), lines.join('\n'));

const territories = read('cldr-localenames-full/main/en/territories.json').main.en.localeDisplayNames.territories;
const languageNames = read('cldr-localenames-full/main/en/languages.json').main.en.localeDisplayNames.languages;
const list = {
	cldr: CLDR_VERSION,
	languages,
	aliases: ALIASES,
	locales: LOCALES.map((tag) => {
		const { l, r } = maximize(tag);
		return { tag, language: languageNames[l], region: territories[`${r}-alt-short`] ?? territories[r ?? ''] };
	})
};
fs.writeFileSync(
	path.join(out, 'locales.json'),
	JSON.stringify(list, null, '\t').replace(/\{\n\t\t\t("tag": .*),\n\t\t\t(.*),\n\t\t\t(.*)\n\t\t\}/g, '{$1, $2, $3}') + '\n'
);
console.log(`wrote ${LOCALES.length} locales, CLDR ${CLDR_VERSION}`);
