import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, test } from 'vitest';

// The console style of .form-input is scoped to Input.svelte, so a bare
// <input class="form-input"> elsewhere renders as the browser's default
// field (#703). Such a page uses Input or SearchField, or styles the class
// in its own <style> (the remote login and session panel do).
const src = resolve(__dirname, '../../../src');

function files(dir: string): string[] {
	const out: string[] = [];
	for (const name of readdirSync(dir)) {
		const p = join(dir, name);
		if (statSync(p).isDirectory()) out.push(...files(p));
		else if (name.endsWith('.svelte')) out.push(p);
	}
	return out;
}

test('no bare form-input field without a style of its own', () => {
	const found: string[] = [];
	for (const f of files(src)) {
		if (f.includes('/lib/ui/')) continue;
		const text = readFileSync(f, 'utf8');
		if (!/<(input|textarea)\b[^>]*\bclass=["'{][^>]*\bform-input\b/.test(text)) continue;
		const style = text.slice(text.lastIndexOf('<style'));
		if (!/(^|[\s,}])\.form-input\b[^{]*\{/m.test(style)) found.push(f.slice(src.length + 1));
	}
	expect(found).toEqual([]);
});
