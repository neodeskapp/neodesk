/**
 * "Loading the console" in every language the console ships: the screen
 * reader hears it while the console starts, before its strings have
 * loaded (#635). The language is the one saved in this browser, else the
 * browser's own. tests/unit/i18n-loading.test.ts keeps the texts equal to
 * shell.loading_console in the language files.
 */
export const LOADING_CONSOLE: Readonly<Record<string, string>> = {
	ar: 'جارٍ تحميل وحدة التحكم',
	cs: 'Načítání konzole',
	da: 'Indlæser konsollen',
	de: 'Die Konsole wird geladen',
	en: 'Loading the console',
	es: 'Cargando la consola',
	fi: 'Ladataan konsolia',
	fr: 'Chargement de la console',
	hi: 'कंसोल लोड हो रहा है',
	hu: 'A konzol betöltése',
	id: 'Memuat konsol',
	it: 'Caricamento della console',
	ja: 'コンソールを読み込んでいます',
	ko: '콘솔을 불러오는 중',
	nb: 'Laster inn konsollen',
	nl: 'De console wordt geladen',
	pl: 'Wczytywanie konsoli',
	pt: 'A carregar a consola',
	ro: 'Se încarcă consola',
	sv: 'Läser in konsolen',
	th: 'กำลังโหลดคอนโซล',
	tr: 'Konsol yükleniyor',
	uk: 'Завантаження консолі',
	vi: 'Đang tải bảng điều khiển',
	'zh-TW': '正在載入主控台',
	zh: '正在加载控制台'
};

/** The text in the saved language, else the first of the browser's languages the console has, else English */
export function loadingConsoleText(saved: string | null, browser: readonly string[]): string {
	for (const tag of [saved ?? '', ...browser]) {
		const text = textFor(tag);
		if (text) return text;
	}
	return LOADING_CONSOLE.en ?? 'Loading the console';
}

/** The text of a language tag: zh-TW for traditional Chinese, else the tag or its first part */
function textFor(tag: string): string | null {
	const t = tag.trim().toLowerCase().replace('_', '-');
	if (!t) return null;
	const codes = /^zh-(tw|hk|mo|hant)/.test(t) ? ['zh-TW'] : [t, t.split('-')[0] ?? t];
	for (const code of codes) if (Object.hasOwn(LOADING_CONSOLE, code)) return LOADING_CONSOLE[code] ?? null;
	return null;
}
