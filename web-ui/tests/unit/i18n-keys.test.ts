/**
 * Every key the console names in t() or tf() is in every language file. A
 * missing key shows the key itself (t) or the English fallback (tf) in
 * every language, so a German page shows an English label.
 */
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';

const src = path.resolve(__dirname, '../../src');
const langDir = path.resolve(__dirname, '../../../neodesk-server/console/static/files/lang');

type Tree = { [k: string]: string | Tree };

function keysOf(tree: Tree, prefix = '', out = new Set<string>()): Set<string> {
	for (const [k, v] of Object.entries(tree)) {
		if (typeof v === 'string') out.add(prefix + k);
		else keysOf(v, `${prefix}${k}.`, out);
	}
	return out;
}

/** The literal keys of t('...') and tf('...') calls, without comments (they hold made-up examples) */
function usedKeys(): Map<string, string> {
	const found = new Map<string, string>();
	const walk = (dir: string) => {
		for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
			const full = path.join(dir, entry.name);
			if (entry.isDirectory()) walk(full);
			else if (/\.(ts|svelte)$/.test(entry.name)) {
				const code = fs
					.readFileSync(full, 'utf8')
					.replace(/\/\*[\s\S]*?\*\//g, '')
					.replace(/<!--[\s\S]*?-->/g, '')
					.replace(/^\s*\/\/.*$/gm, '');
				// A key the code completes ('x.status_' + s) is not a literal key
				for (const m of code.matchAll(/\bt[f]?\(\s*(['"])([a-z][\w-]*(?:\.[\w-]+)+)\1\s*[,)]/g)) {
					const key = m[2] ?? '';
					if (!found.has(key)) found.set(key, path.relative(src, full).split(path.sep).join('/'));
				}
			}
		}
	};
	walk(src);
	return found;
}

const used = usedKeys();
const languages = fs.readdirSync(langDir).filter((f) => f.endsWith('.json'));

describe('translation keys', () => {
	test('the scan finds the console keys', () => {
		expect(used.size).toBeGreaterThan(5000);
		expect(used.get('common.cancel')).toBeDefined();
	});

	test.each(languages)('%s has every key the console uses', (file) => {
		const keys = keysOf(JSON.parse(fs.readFileSync(path.join(langDir, file), 'utf8')) as Tree);
		const missing = [...used].filter(([key]) => !keys.has(key)).map(([key, where]) => `${key} (${where})`);
		expect(missing).toEqual([]);
	});
});
