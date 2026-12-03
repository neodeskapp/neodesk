// Writes intl-vectors.json: what a browser's Intl gives, for every Formats
// locale in ../locales.json (aliases too) and every humanize formatter.
// TestIntlVectors checks the Go package against it.
//
//   node neodesk-server/humanize/testdata/intl-vectors.ts
//
// Needs Node 22.18 or newer (it runs TypeScript as it is) with full ICU
// (the default build), and the CLDR packages of
// ../gen (npm ci there) for each region's currency. Write it with the Node
// whose ICU carries the CLDR version of ../cldr.json; the script refuses
// any other.
//
// Where Go can't match Intl, intl-accepted.json records the accepted
// output and why; the script copies it into the vector.
//
// The size, rate, duration and clock functions below are the rules of
// STANDARD.md section 4 and 5 written with Intl, as the console's format
// module writes them.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const read = (p: string): any => JSON.parse(fs.readFileSync(path.join(here, p), 'utf8'));

interface LocaleList {
	cldr: string;
	aliases: Record<string, string>;
	locales: { tag: string }[];
}
interface CurrencyInfo {
	_to?: string;
	_tender?: string;
}
interface CurrencyData {
	region: Record<string, Record<string, CurrencyInfo>[]>;
	fractions: Record<string, { _digits: string }>;
}
interface Vector {
	l: string;
	f: string;
	a: unknown[];
	c?: string;
	z?: string;
	w: string;
	go?: string;
	why?: string;
}
interface Accepted {
	l: string;
	f: string;
	a: unknown[];
	c?: string;
	z?: string;
	intl: string;
	go: string;
	why: string;
}

const list: LocaleList = read('../locales.json');
const cldrMajor = list.cldr.split('.')[0];
if ((process.versions.cldr ?? '').split('.')[0] !== cldrMajor) {
	throw new Error(`Node's ICU has CLDR ${process.versions.cldr}, the data is CLDR ${list.cldr}`);
}
const currencyData: CurrencyData = read('../gen/node_modules/cldr-core/supplemental/currencyData.json').supplemental.currencyData;
const accepted: Accepted[] = read('intl-accepted.json');

/* ── The formatters, with Intl ───────────────────────────────────── */

const number = (loc: string, v: number, o: Intl.NumberFormatOptions = {}): string => new Intl.NumberFormat(loc, o).format(v);

function unit(loc: string, name: string, v: number, maxFraction: number): string {
	return number(loc, v, { style: 'unit', unit: name, unitDisplay: 'short', maximumFractionDigits: maxFraction });
}

interface Step {
	unit: string;
	size: number;
	fraction: number;
	fixed?: boolean;
}

function scale(loc: string, v: number, ladder: Step[]): string {
	let i = 0;
	while (i + 1 < ladder.length && v >= (ladder[i + 1]?.size ?? Infinity)) i++;
	for (;;) {
		const u = ladder[i];
		if (!u) throw new Error('empty ladder');
		// The value as Intl rounds it (half away from zero on the decimal).
		const shown = Number(number('en', v / u.size, { maximumFractionDigits: u.fraction, useGrouping: false }));
		if (shown >= 1000 && i + 1 < ladder.length) {
			i++;
			continue;
		}
		if (u.fixed) return `${number(loc, v / u.size, { maximumFractionDigits: u.fraction })} ${u.unit}`;
		return unit(loc, u.unit, v / u.size, u.fraction);
	}
}

const sizes: Step[] = [
	{ unit: 'B', size: 1, fraction: 0, fixed: true },
	{ unit: 'kilobyte', size: 1e3, fraction: 0 },
	{ unit: 'megabyte', size: 1e6, fraction: 1 },
	{ unit: 'gigabyte', size: 1e9, fraction: 1 },
	{ unit: 'terabyte', size: 1e12, fraction: 1 }
];
const bitRates: Step[] = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s'].map((u, i) => ({ unit: u, size: 1000 ** i, fraction: i < 2 ? 0 : 1, fixed: true }));
const byteRates: Step[] = ['B/s', 'kB/s', 'MB/s', 'GB/s'].map((u, i) => ({ unit: u, size: 1000 ** i, fraction: i < 2 ? 0 : 1, fixed: true }));

function duration(loc: string, seconds: number): string {
	const s = Math.round(seconds);
	const parts: [string, number][] = [
		['day', Math.floor(s / 86400)],
		['hour', Math.floor((s % 86400) / 3600)],
		['minute', Math.floor((s % 3600) / 60)],
		['second', s % 60]
	];
	const i = parts.findIndex(([, n]) => n > 0);
	const first = parts[i];
	if (!first) return unit(loc, 'second', 0, 0);
	let text = unit(loc, first[0], first[1], 0);
	const next = parts[i + 1];
	if (next && next[1] > 0) text += ' ' + unit(loc, next[0], next[1], 0);
	return text;
}

function millis(loc: string, ms: number): string {
	const n = Math.round(ms);
	return n < 1000 ? unit(loc, 'millisecond', n, 0) : duration(loc, n / 1000);
}

function clock(loc: string, seconds: number): string {
	const h = Math.floor(seconds / 3600);
	const m = Math.floor((seconds % 3600) / 60);
	const s = seconds % 60;
	const plain = (n: number): string => number(loc, n, { useGrouping: false });
	const two = (n: number): string => number(loc, n, { useGrouping: false, minimumIntegerDigits: 2 });
	return h > 0 ? `${plain(h)}:${two(m)}:${two(s)}` : `${plain(m)}:${two(s)}`;
}

const HOUR_CYCLE: Record<string, 'h12' | 'h23' | undefined> = { auto: undefined, '12h': 'h12', '24h': 'h23' };
const dateOptions: Record<string, Intl.DateTimeFormatOptions> = {
	date: { dateStyle: 'medium' },
	longDate: { dateStyle: 'long' },
	month: { year: 'numeric', month: 'long' },
	time: { timeStyle: 'short' },
	timeSec: { timeStyle: 'medium' },
	dateTime: { dateStyle: 'medium', timeStyle: 'short' }
};

/* ── Cases ───────────────────────────────────────────────────────── */

// Each instant in its own zone: whole-hour, DST and half-hour offsets,
// AM and PM, noon, midnight, single-digit days, months and hours.
const instants: [string, string][] = [
	['2026-12-02T14:03:05Z', 'UTC'],
	['2026-01-05T09:05:07Z', 'Europe/Berlin'],
	['2026-07-15T04:05:00Z', 'America/New_York'],
	['2026-03-01T06:30:00Z', 'Asia/Kolkata'],
	['2026-06-30T22:59:59Z', 'Europe/Berlin'],
	['2026-10-10T18:30:00Z', 'Asia/Kolkata'],
	['2026-04-09T19:15:30Z', 'UTC']
];
const numbers: [number, number][] = [
	[0, 3], [1, 0], [-1, 2], [0.5, 0], [1.5, 0], [2.5, 0], [0.125, 2], [2.675, 2], [1.005, 2], [999.95, 1],
	[1234, 0], [12345, 0], [123456, 2], [1234567.891, 3], [-1234.5678, 2], [1000000, 0], [0.001, 3], [42.1, 1]
];
const fixed: [number, number][] = [[0, 2], [1234.5, 2], [-0.5, 1], [12, 0], [3.14159, 3]];
const ints = [0, 7, -42, 1234, 12345, 1234567, 9007199254740991];
const percents: [number, number][] = [[0, 0], [5, 0], [62, 0], [62.5, 1], [99.95, 1], [100, 0], [1234.5, 1], [-12, 0]];
const byteSizes = [0, 1, 999, 1000, 1499, 1500, 99999, 999499, 999500, 999999, 1000000, 1500000, 1234567, 99949999, 999949999, 999950000, 1500000000, 1000000000000, 25000000000000];
const rates = [0, 1, 999, 1000, 850000, 999499, 999500, 12500000, 999960000, 1200000000];
const durations = [0, 0.4, 1, 59, 60, 61, 119, 3600, 3660, 7500, 86399, 86400, 90000, 93784, 172800, 1000000];
const millisCases = [0, 0.4, 1, 8, 250.5, 999, 999.6, 1000, 1500, 61000];
const clocks = [0, 7, 59, 60, 247, 3599, 3600, 3723, 36000, 360000];
const lists: string[][] = [[], ['A'], ['A', 'B'], ['A', 'B', 'C'], ['A', 'B', 'C', 'D'], ['Ana', 'Inés'], ['Ana', 'hierro'], ['Ana', 'Hilda']];

function localCurrency(region: string | undefined): string | null {
	const entries = currencyData.region[region ?? ''] ?? [];
	for (const entry of entries) {
		for (const [code, info] of Object.entries(entry)) if (!info._to && info._tender !== 'false') return code;
	}
	return null;
}
const minorDigits = (code: string): number => Number((currencyData.fractions[code] ?? currencyData.fractions.DEFAULT)?._digits);

function moneyCases(region: string | undefined): [number, string, number][] {
	const cases: [number, string][] = [[123450, 'EUR'], [-123450, 'USD'], [123450, 'CHF'], [1235, 'JPY'], [1234567, 'BHD'], [100, 'GBP'], [0, 'EUR'], [99, 'EUR'], [123456789, 'EUR']];
	const local = localCurrency(region);
	if (local) cases.push([123456, local], [-5, local]);
	return cases.map(([minor, code]): [number, string, number] => [minor, code, minorDigits(code)]);
}

/* ── Output ──────────────────────────────────────────────────────── */

const vectors: Vector[] = [];
const add = (l: string, f: string, a: unknown[], want: string, extra: { c?: string; z?: string } = {}): void => {
	vectors.push({ l, f, a, ...extra, w: want });
};

const tags = [...list.locales.map((x) => x.tag), ...Object.keys(list.aliases)];
for (const l of tags) {
	const region = l.split('-')[1];
	for (const [iso, zone] of instants) {
		const d = new Date(iso);
		for (const [f, o] of Object.entries(dateOptions)) {
			const cycles = 'timeStyle' in o ? Object.keys(HOUR_CYCLE) : ['auto'];
			for (const c of cycles) {
				const hourCycle = HOUR_CYCLE[c];
				const want = new Intl.DateTimeFormat(l, { ...o, timeZone: zone, ...(hourCycle ? { hourCycle } : {}) }).format(d);
				add(l, f, [iso], want, { c, z: zone });
			}
		}
	}
	for (const [v, max] of numbers) add(l, 'number', [v, max], number(l, v, { maximumFractionDigits: max }));
	for (const [v, digits] of fixed) add(l, 'fixed', [v, digits], number(l, v, { minimumFractionDigits: digits, maximumFractionDigits: digits }));
	for (const n of ints) add(l, 'int', [n], number(l, n, { maximumFractionDigits: 0 }));
	for (const [v, max] of percents) add(l, 'percent', [v, max], number(l, v / 100, { style: 'percent', maximumFractionDigits: max }));
	for (const [minor, code, digits] of moneyCases(region)) {
		add(l, 'money', [minor, code, digits], number(l, minor / 10 ** digits, { style: 'currency', currency: code }));
	}
	for (const n of byteSizes) add(l, 'bytes', [n], scale(l, n, sizes));
	for (const n of rates) {
		add(l, 'bitRate', [n], scale(l, n, bitRates));
		add(l, 'byteRate', [n], scale(l, n, byteRates));
	}
	for (const s of durations) add(l, 'duration', [s], duration(l, s));
	for (const ms of millisCases) add(l, 'millis', [ms], millis(l, ms));
	for (const s of clocks) add(l, 'clock', [s], clock(l, s));
	for (const items of lists) add(l, 'list', [items], new Intl.ListFormat(l, { type: 'conjunction', style: 'long' }).format(items));
}

const key = (v: Vector | Accepted): string => JSON.stringify([v.l, v.f, v.a, v.c ?? null, v.z ?? null]);
const acceptedByKey = new Map(accepted.map((a) => [key(a), a]));
const used = new Set<string>();
for (const v of vectors) {
	const a = acceptedByKey.get(key(v));
	if (!a) continue;
	if (a.intl !== v.w) throw new Error(`intl-accepted.json: Intl now gives ${JSON.stringify(v.w)} for ${key(v)}, not ${JSON.stringify(a.intl)}`);
	v.go = a.go;
	v.why = a.why;
	used.add(key(v));
}
for (const a of accepted) if (!used.has(key(a))) throw new Error(`intl-accepted.json: no vector ${key(a)}`);

const meta = { data: list.cldr, node: process.versions.node, icu: process.versions.icu, cldr: process.versions.cldr, tz: process.versions.tz };
const body = vectors.map((v) => JSON.stringify(v)).join(',\n');
fs.writeFileSync(path.join(here, 'intl-vectors.json'), `{"meta": ${JSON.stringify(meta)},\n"vectors": [\n${body}\n]}\n`);
console.log(`wrote ${vectors.length} vectors for ${tags.length} locales`);
