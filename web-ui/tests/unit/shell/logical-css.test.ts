/**
 * The shell is drawn right to left in Arabic: its styles say start and end
 * (padding-inline, inset-inline), never left and right, so a padding that
 * differs on the two sides follows the reading direction.
 */
import fs from 'node:fs';
import path from 'node:path';
import { expect, test } from 'vitest';

const dir = path.resolve(__dirname, '../../../src/lib/shell');

/** The values of a shorthand, var(...) and calc(...) kept whole */
function parts(value: string): string[] {
	const out: string[] = [];
	let depth = 0;
	let word = '';
	for (const ch of value.trim()) {
		if (ch === '(') depth++;
		if (ch === ')') depth--;
		if (/\s/.test(ch) && depth === 0) {
			if (word) out.push(word);
			word = '';
		} else word += ch;
	}
	if (word) out.push(word);
	return out;
}

/** Declarations in a component's style block that fix a side by name */
function physical(file: string): string[] {
	const source = fs.readFileSync(path.join(dir, file), 'utf8');
	const style = source.slice(source.indexOf('<style'));
	const found: string[] = [];
	for (const line of style.split('\n')) {
		const decl = line.trim();
		if (/^(padding|margin|border)-(left|right)\b/.test(decl)) found.push(`${file}: ${decl}`);
		// Four values whose left and right differ: padding: 1px 2px 3px 4px
		const short = /^(padding|margin):\s*(.+);/.exec(decl);
		const values = short ? parts(short[2]!) : [];
		if (values.length === 4 && values[1] !== values[3]) found.push(`${file}: ${decl}`);
	}
	return found;
}

test('the shell names no side of a padding or margin by left or right', () => {
	const files = fs.readdirSync(dir).filter((f) => f.endsWith('.svelte'));
	// NeoDesk's own parts of the frame; the kit checks its own
	expect(files.length).toBeGreaterThan(3);
	expect(files.flatMap(physical)).toEqual([]);
});
