import { beforeEach, describe, expect, test } from 'vitest';
import { setStrings, t, tf, tn, pluralKey, has, i18n } from '../../src/lib/i18n/i18n.svelte.ts';
import {
	formatBytes,
	formatDate,
	formatDuration,
	formatNumber,
	formatPercent,
	formatRelative,
	parseDate
} from '../../src/lib/i18n/format.ts';

const EN = {
	common: { cancel: 'Cancel', copy_value: 'Copy {value}' },
	devices: { count: '{count} devices, {online} online' },
	time: {
		just_now: 'just now',
		minutes_ago: '{count} minutes ago',
		hours_ago: '{count}h ago',
		days_ago: '{count}d ago'
	}
};

beforeEach(() => setStrings('en', 'ltr', EN));

describe('t', () => {
	test('reads nested keys and fills placeholders', () => {
		expect(t('common.cancel')).toBe('Cancel');
		expect(t('devices.count', { count: 6, online: 3 })).toBe('6 devices, 3 online');
	});
	test('unknown keys come back as the key, missing params stay as placeholders', () => {
		expect(t('nope.missing')).toBe('nope.missing');
		expect(t('common.copy_value')).toBe('Copy {value}');
		expect(t('common')).toBe('common');
	});
	test('prototype keys never resolve', () => {
		expect(t('__proto__.toString')).toBe('__proto__.toString');
		expect(t('constructor')).toBe('constructor');
		expect(has('common.__proto__')).toBe(false);
	});
	test('tf falls back to English text for keys not loaded yet', () => {
		expect(tf('new.key', 'Copy {value}', { value: 'x' })).toBe('Copy x');
		expect(tf('common.cancel', 'Abort')).toBe('Cancel');
	});
	test('switching strings sets lang and dir on <html>', () => {
		setStrings('ar', 'rtl', { common: { cancel: 'إلغاء' } });
		expect(document.documentElement.dir).toBe('rtl');
		expect(document.documentElement.lang).toBe('ar');
		expect(t('common.cancel')).toBe('إلغاء');
		expect(i18n.lang).toBe('ar');
	});
	test('a count text takes the one form for 1 and the other form for the rest', () => {
		setStrings('en', 'ltr', { files: { n_one: '{count} file', n: '{count} files' } });
		expect(tn('files.n_one', 'files.n', 1)).toBe('1 file');
		expect(tn('files.n_one', 'files.n', 0)).toBe('0 files');
		expect(tn('files.n_one', 'files.n', 1234)).toBe('1,234 files');
	});
	test('a count text takes the forms a language adds after the other key', () => {
		setStrings('pl', 'ltr', {
			files: { n_one: '{count} plik', n: '{count} plików', 'n#few': '{count} pliki' }
		});
		expect([1, 2, 4, 5, 12, 22, 25].map((n) => tn('files.n_one', 'files.n', n))).toEqual([
			'1 plik',
			'2 pliki',
			'4 pliki',
			'5 plików',
			'12 plików',
			'22 pliki',
			'25 plików'
		]);
		const ar = (n: number) => new Intl.NumberFormat('ar').format(n);
		setStrings('ar', 'rtl', {
			files: {
				n_one: 'ملف واحد',
				n: '{count} ملف',
				'n#zero': 'لا ملفات',
				'n#two': 'ملفان',
				'n#few': '{count} ملفات',
				'n#many': '{count} ملفًا'
			}
		});
		expect([0, 1, 2, 3, 11, 100].map((n) => tn('files.n_one', 'files.n', n))).toEqual([
			'لا ملفات',
			'ملف واحد',
			'ملفان',
			`${ar(3)} ملفات`,
			`${ar(11)} ملفًا`,
			`${ar(100)} ملف`
		]);
	});
	test('a language without the extra form uses its other form', () => {
		setStrings('cs', 'ltr', { files: { n_one: '{count} soubor', n: 'Soubory: {count}' } });
		expect(tn('files.n_one', 'files.n', 3)).toBe('Soubory: 3');
		expect(pluralKey('files.n_one', 'files.n', 3)).toBe('files.n');
	});
	test('the one text serves other counts of the one form only when it holds the count', () => {
		setStrings('uk', 'ltr', {
			files: { n_one: '{count} файл', n: '{count} файлів', 'n#few': '{count} файли' }
		});
		expect(tn('files.n_one', 'files.n', 21)).toBe('21 файл');
		setStrings('pt', 'ltr', { files: { n_one: 'Um arquivo', n: '{count} arquivos' } });
		expect(tn('files.n_one', 'files.n', 1)).toBe('Um arquivo');
		expect(tn('files.n_one', 'files.n', 0)).toBe('0 arquivos');
		setStrings('pt', 'ltr', { files: { n_one: '{count} arquivo', n: '{count} arquivos' } });
		expect(tn('files.n_one', 'files.n', 0)).toBe('0 arquivo');
	});
});

describe('dates', () => {
	test('API timestamps carry their zone; text without one, empty and zero dates are none', () => {
		expect(parseDate('2026-11-08T17:05:28.123Z')?.toISOString()).toBe('2026-11-08T17:05:28.123Z');
		expect(parseDate('2026-11-08T18:05:28+01:00')?.toISOString()).toBe('2026-11-08T17:05:28.000Z');
		expect(parseDate('2026-11-08')?.toISOString()).toBe('2026-11-08T00:00:00.000Z');
		expect(parseDate('2026-11-08 17:05:28')).toBeNull();
		expect(parseDate('2026-11-08T17:05:28')).toBeNull();
		expect(parseDate('')).toBeNull();
		expect(parseDate(0)).toBeNull();
		expect(parseDate('0001-01-01T00:00:00Z')).toBeNull();
		expect(parseDate('garbage')).toBeNull();
		expect(formatDate(null)).toBe('-');
		expect(formatDate(null, {}, 'Never')).toBe('Never');
	});
	test('a date and time style comes alone, without the default fields (the guest page asks for one)', () => {
		const when = '2026-11-08T17:05:28Z';
		expect(formatDate(when, { dateStyle: 'medium', timeStyle: 'short' })).toBe(
			new Date(when).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })
		);
		expect(formatDate(when, { dateStyle: 'long' })).toBe(
			new Date(when).toLocaleDateString('en', { dateStyle: 'long' })
		);
	});
	test('relative time up to a week, then the date', () => {
		const now = Date.parse('2026-11-09T12:00:00Z');
		expect(formatRelative('2026-11-09T11:59:30Z', '-', now)).toBe('just now');
		expect(formatRelative('2026-11-09T11:55:00Z', '-', now)).toBe('5 minutes ago');
		expect(formatRelative('2026-11-09T09:00:00Z', '-', now)).toBe('3 hours ago');
		expect(formatRelative('2026-11-07T12:00:00Z', '-', now)).toBe('2 days ago');
		expect(formatRelative('2026-10-01T12:00:00Z', '-', now)).toBe(formatDate('2026-10-01T12:00:00Z'));
	});
	test('relative time in the console language, with its plural forms', () => {
		const now = Date.parse('2026-11-09T12:00:00Z');
		setStrings('de', 'ltr', { time: { just_now: 'gerade eben', days_ago: 'Vor {count} Tag(en)' } });
		expect(formatRelative('2026-11-09T11:59:30Z', '-', now)).toBe('gerade eben');
		expect(formatRelative('2026-11-09T11:55:00Z', '-', now)).toBe('vor 5 Minuten');
		expect(formatRelative('2026-11-08T12:00:00Z', '-', now)).toBe('vor 1 Tag');
		expect(formatRelative('2026-11-07T12:00:00Z', '-', now)).toBe('vor 2 Tagen');
		setStrings('pl', 'ltr', {});
		expect(formatRelative('2026-11-07T12:00:00Z', '-', now)).toBe('2 dni temu');
		expect(formatRelative('2026-11-04T12:00:00Z', '-', now)).toBe('5 dni temu');
	});
	test('a time ahead says in how long, not just now', () => {
		const now = Date.parse('2026-11-09T12:00:00Z');
		expect(formatRelative('2026-11-09T12:20:00Z', '-', now)).toBe('in 20 minutes');
		expect(formatRelative('2026-11-11T12:00:00Z', '-', now)).toBe('in 2 days');
		expect(formatRelative('2026-12-01T12:00:00Z', '-', now)).toBe(formatDate('2026-12-01T12:00:00Z'));
	});
	test('a language the browser has no formats for uses the strings', () => {
		const now = Date.parse('2026-11-09T12:00:00Z');
		setStrings('xx-nope', 'ltr', { time: { minutes_ago: '{count} min from the strings' } });
		expect(formatRelative('2026-11-09T11:55:00Z', '-', now)).toBe('5 min from the strings');
	});
});

describe('numbers', () => {
	test('format like the old helpers', () => {
		expect(formatNumber(12345)).toBe('12,345');
		expect(formatNumber('')).toBe('');
		expect(formatBytes(152)).toBe('152 B');
		// decimal units: 1 kB is 1000 bytes, so limits read as round figures
		expect(formatBytes(1610612736)).toBe('1.6 GB');
		expect(formatBytes(1_500_000_000)).toBe('1.5 GB');
		expect(formatBytes(25_000_000)).toBe('25 MB');
		expect(formatBytes(512_000)).toBe('512 kB');
		expect(formatBytes(742_400)).toBe('742 kB');
		expect(formatBytes(999_999)).toBe('1 MB');
		expect(formatBytes(1_000)).toBe('1 kB');
		expect(formatBytes(999)).toBe('999 B');
		expect(formatBytes(-1)).toBe('');
		expect(formatDuration(183600)).toBe('2d 3h');
		expect(formatDuration(340)).toBe('5m 40s');
		expect(formatDuration(96120, { largest: 'hour' })).toBe('26h 42m');
		expect(formatDuration(0)).toBe('0s');
		expect(formatPercent(62)).toBe('62%');
		expect(formatPercent(0.625, { fraction: true, digits: 1 })).toBe('62.5%');
	});
	test('follow the console language', () => {
		setStrings('de', 'ltr', EN);
		expect(formatNumber(12345.5)).toBe('12.345,5');
	});
});

describe('formatter reuse (a long list formats thousands of values)', () => {
	test('one date and one number formatter per language and options', () => {
		const dates = vi.spyOn(Intl, 'DateTimeFormat');
		const numbers = vi.spyOn(Intl, 'NumberFormat');
		const when = '2026-11-08T17:05:28Z';
		const first = formatDate(when, { weekday: 'long' });
		for (let i = 0; i < 50; i++) {
			formatDate(when, { weekday: 'long' });
			formatNumber(i, { minimumIntegerDigits: 3 });
		}
		expect(dates).toHaveBeenCalledTimes(1);
		expect(numbers).toHaveBeenCalledTimes(1);
		// Same output as before the cache, and another language gets its own
		expect(first).toBe(new Date(when).toLocaleString('en', { ...DEFAULT_DATE_FOR_TEST, weekday: 'long' }));
		setStrings('de', 'ltr', EN);
		expect(formatDate(when, { weekday: 'long' })).toBe(
			new Date(when).toLocaleString('de', { ...DEFAULT_DATE_FOR_TEST, weekday: 'long' })
		);
	});

	test('with no date or time field the output matches toLocaleString (date and time)', () => {
		const when = new Date('2026-11-08T17:05:28Z');
		const none = { year: undefined, month: undefined, day: undefined, hour: undefined, minute: undefined };
		expect(formatDate(when, none)).toBe(when.toLocaleString('en', none));
	});

	test('the language check runs once per language', () => {
		const check = vi.spyOn(Intl.DateTimeFormat, 'supportedLocalesOf');
		setStrings('fr', 'ltr', EN);
		for (let i = 0; i < 20; i++) expect(i18n.locale).toBe('fr');
		expect(check).toHaveBeenCalledTimes(1);
	});
});

const DEFAULT_DATE_FOR_TEST: Intl.DateTimeFormatOptions = {
	year: 'numeric',
	month: 'short',
	day: 'numeric',
	hour: '2-digit',
	minute: '2-digit'
};
