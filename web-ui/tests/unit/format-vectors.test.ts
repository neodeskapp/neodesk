/**
 * The console and the server write the same text for the same reader:
 * format.ts against neodesk-server/humanize/testdata/intl-vectors.json,
 * the vectors the Go package humanize is tested with (every Formats
 * locale, its aliases, and every formatter, on each clock and in several
 * zones). Intl's data changes between ICU releases, so the vectors only
 * hold for the CLDR release they were written with; on another one the
 * test says so and skips.
 */
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, test } from 'vitest';
import {
	formatBitRate,
	formatByteRate,
	formatBytes,
	formatClock,
	formatDate,
	formatDateTime,
	formatDuration,
	formatList,
	formatMoney,
	formatMonth,
	formatNumber,
	formatPercent,
	formatTime
} from '../../src/lib/i18n/format.ts';
import { setFormatPrefs } from '../../src/lib/i18n/prefs.svelte.ts';

interface Vector {
	l: string;
	f: string;
	a: unknown[];
	c?: string;
	z?: string;
	w: string;
}

const file = path.resolve(__dirname, '../../../neodesk-server/humanize/testdata/intl-vectors.json');
const { meta, vectors } = JSON.parse(fs.readFileSync(file, 'utf8')) as {
	meta: { cldr: string };
	vectors: Vector[];
};
const major = (v: string | undefined) => (v ?? '').split('.')[0];
const sameData = major(process.versions.cldr) === major(meta.cldr);

/** The module's function for each formatter of the vectors */
const formatters: Record<string, (a: unknown[]) => string> = {
	date: ([at]) => formatDate(at),
	month: ([at]) => formatMonth(at),
	time: ([at]) => formatTime(at),
	timeSec: ([at]) => formatTime(at, { seconds: true }),
	dateTime: ([at]) => formatDateTime(at),
	number: ([v, max]) => formatNumber(v, { maximumFractionDigits: max as number }),
	fixed: ([v, digits]) =>
		formatNumber(v, { minimumFractionDigits: digits as number, maximumFractionDigits: digits as number }),
	int: ([v]) => formatNumber(v, { maximumFractionDigits: 0 }),
	percent: ([v, max]) => formatPercent(v, { digits: max as number }),
	// The vectors give CLDR's digits, which differ from ISO 4217's for a few
	// currencies (HUF, COP, IDR): the amount is the same for both sides
	money: ([minor, code, digits]) => formatMoney(minor as number, code as string, digits as number),
	bytes: ([v]) => formatBytes(v),
	bitRate: ([v]) => formatBitRate(v),
	byteRate: ([v]) => formatByteRate(v),
	duration: ([v]) => formatDuration(v),
	clock: ([v]) => formatClock(v),
	list: ([items]) => formatList(items as string[])
};

afterAll(() => setFormatPrefs({ formats: 'auto', clock: 'auto', timeZone: '' }));

describe.skipIf(!sameData)(`intl-vectors.json (CLDR ${meta.cldr})`, () => {
	// The long date is for mails and PDF heads only; the console has none
	const kinds = [...new Set(vectors.map((v) => v.f))].filter((f) => f !== 'longDate');

	test('every formatter of the vectors has its function', () => {
		expect(kinds.filter((f) => !formatters[f])).toEqual([]);
	});

	test.each(kinds)('%s', (kind) => {
		const format = formatters[kind]!;
		const wrong: string[] = [];
		for (const v of vectors.filter((x) => x.f === kind)) {
			setFormatPrefs({ formats: v.l, clock: v.c ?? 'auto', timeZone: v.z ?? 'UTC' });
			const got = format(v.a);
			if (got !== v.w)
				wrong.push(
					`${v.l} ${JSON.stringify(v.a)} ${v.c ?? ''} ${v.z ?? ''}: ${JSON.stringify(got)}, want ${JSON.stringify(v.w)}`
				);
		}
		expect(wrong.slice(0, 20), `${wrong.length} differ`).toEqual([]);
	});
});

test.runIf(!sameData)('the vectors are for another CLDR release', () => {
	console.warn(
		`intl-vectors.json is from CLDR ${meta.cldr}, this Node has ${process.versions.cldr}: not compared`
	);
});
