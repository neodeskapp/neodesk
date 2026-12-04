/**
 * Playwright loads every spec in e2e/ in plain Node, without the Svelte
 * compiler. A module a spec imports from src/ must therefore not reach a
 * .svelte or .svelte.ts file through its imports: runes like $state are
 * not defined there, and every e2e shard stops before its first test.
 * This follows the value imports (type-only imports are erased) from each
 * spec through src/ and names the chain that reaches Svelte.
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const LIB = join(ROOT, 'src/lib');

/** The modules a file imports at run time, as paths; packages are left out */
export function valueImports(file: string, source: string): string[] {
	const out: string[] = [];
	const re = /^\s*(?:import|export)\s+(type\s+)?(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/gm;
	for (const m of source.matchAll(re)) {
		const [, typeOnly, spec] = m;
		if (typeOnly || !spec) continue;
		let path: string;
		if (spec === '#lib') path = join(LIB, 'index.ts');
		else if (spec.startsWith('#lib/')) path = join(LIB, spec.slice(5));
		else if (spec.startsWith('.')) path = resolve(dirname(file), spec);
		else continue;
		if (!existsSync(path) && existsSync(path + '.ts')) path += '.ts';
		out.push(path);
	}
	return out;
}

/** The import chain from file to the first Svelte module, or null */
export function svelteChain(file: string, seen = new Set<string>()): string[] | null {
	if (file.endsWith('.svelte') || file.endsWith('.svelte.ts')) return [file];
	if (seen.has(file) || !existsSync(file)) return null;
	seen.add(file);
	for (const next of valueImports(file, readFileSync(file, 'utf8'))) {
		const chain = svelteChain(next, seen);
		if (chain) return [file, ...chain];
	}
	return null;
}

describe('what the e2e specs import from src', () => {
	const specs = readdirSync(join(ROOT, 'e2e'), { recursive: true })
		.map(String)
		.filter((f) => f.endsWith('.ts'))
		.map((f) => join(ROOT, 'e2e', f));

	test('finds the specs', () => {
		expect(specs.length).toBeGreaterThan(0);
	});

	test.each(specs.map((s) => [relative(ROOT, s), s]))('%s stays outside Svelte', (_, spec) => {
		const chain = svelteChain(spec);
		expect(chain?.map((f) => relative(ROOT, f)).join(' -> ') ?? null).toBeNull();
	});

	test('the check sees a rune module behind a plain one', () => {
		// format.ts imports i18n.svelte.ts
		expect(svelteChain(join(LIB, 'i18n/format.ts'))?.map((f) => relative(ROOT, f))).toEqual([
			'src/lib/i18n/format.ts',
			'src/lib/i18n/i18n.svelte.ts'
		]);
		expect(valueImports('/x/a.ts', "import type { A } from './b.ts';\nimport { c } from './c.ts';")).toEqual([
			'/x/c.ts'
		]);
	});
});
