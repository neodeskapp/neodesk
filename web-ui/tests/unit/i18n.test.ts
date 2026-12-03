import { beforeEach, describe, expect, test } from 'vitest';
import { setStrings, t, tf, tn, pluralKey, has, i18n } from '../../src/lib/i18n/i18n.svelte.ts';
import { setFormatPrefs } from '../../src/lib/i18n/prefs.svelte.ts';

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
		// The count is in the reader's Formats, here Arabic digits
		setFormatPrefs({ formats: 'ar-EG' });
		const ar = (n: number) => new Intl.NumberFormat('ar-EG').format(n);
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
		setFormatPrefs({ formats: 'auto' });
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

describe('the console language', () => {
	test('the language check runs once per language', () => {
		const check = vi.spyOn(Intl.DateTimeFormat, 'supportedLocalesOf');
		setStrings('fr', 'ltr', EN);
		for (let i = 0; i < 20; i++) expect(i18n.locale).toBe('fr');
		expect(check).toHaveBeenCalledTimes(1);
	});
});
