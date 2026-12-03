/** Small text helpers for the clients and enrollment pages */

/**
 * A translated text cut at a placeholder, so a link or a component can go
 * in its place: around('Client {version}', '{version}') → ['Client ', '']
 */
export function around(text: string, token: string): [string, string] {
	const at = text.indexOf(token);
	return at === -1 ? [text, ''] : [text.slice(0, at), text.slice(at + token.length)];
}

/** A part of a translated text: words, or the place of a placeholder */
export type Piece = { text: string; slot?: undefined } | { slot: string; text?: undefined };

/**
 * A translated text cut at the placeholders in slots, so components go in
 * their places and the words and separators between them stay the
 * translation's: pieces('{date}, {result}', ['date', 'result']) →
 * [{ slot: 'date' }, { text: ', ' }, { slot: 'result' }]
 */
export function pieces(text: string, slots: readonly string[]): Piece[] {
	if (!slots.length) return text ? [{ text }] : [];
	const at = new RegExp(`\\{(${slots.map((s) => s.replace(/\W/g, '')).join('|')})\\}`, 'g');
	const out: Piece[] = [];
	let from = 0;
	for (const m of text.matchAll(at)) {
		if (m.index > from) out.push({ text: text.slice(from, m.index) });
		out.push({ slot: m[1] ?? '' });
		from = m.index + m[0].length;
	}
	if (from < text.length) out.push({ text: text.slice(from) });
	return out;
}
