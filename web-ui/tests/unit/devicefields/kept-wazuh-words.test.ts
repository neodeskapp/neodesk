/**
 * The device fields a Wazuh connection keeps are named in English when the
 * server makes them. The console says their names, help and agent states
 * in the reader's language as long as nobody renamed them; this checks
 * that every field, help text and choice the Go code makes has its words,
 * so a renamed field on the server doesn't fall back to English unnoticed.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { setStrings } from '#lib/i18n/i18n.svelte.ts';
import { fieldChoiceLabel, fieldHelp, fieldLabel } from '#lib/devicefields/words.ts';

const pkg = resolve(__dirname, '../../../../neodesk-server/console/wazuh');
const go = ['fields.go', 'state_fields.go']
	.map((file) => readFileSync(resolve(pkg, file), 'utf8'))
	.join('\n');
const lang = (code: string) =>
	JSON.parse(
		readFileSync(
			resolve(__dirname, `../../../../neodesk-server/console/static/files/lang/${code}.json`),
			'utf8'
		)
	);

/** The Go constant names of the kept fields and their keys: FieldAgent = "wazuh_agent" */
const keys = new Map(
	[...go.matchAll(/^\s*(Field\w+)\s*=\s*"(wazuh_\w+)"$/gm)].map(([, name, key]) => [name, key])
);
/** Each kept field as the server makes it: its key and English label */
const made = [
	...go.matchAll(/Key: ptrTo\((Field\w+)\), Label: ptrTo\("([^"]+)"\)/g),
	...go.matchAll(/keptStateInput\(org, (Field\w+), "([^"]+)"/g)
].map(([, name, label]) => ({ key: keys.get(name ?? '') ?? name, label: label ?? '' }));
const helps = [
	...go.matchAll(/const keptHelp = "([^"]+)"/g),
	...go.matchAll(/Help: ptrTo\("([^"]+)"\)/g)
].map(([, help]) => help ?? '');
const choices = [...go.matchAll(/^\s*\{"\w*", "([^"]+)"\},$/gm)].map(([, label]) => label ?? '');

afterAll(() => setStrings('en', 'ltr', {}));

describe('kept Wazuh device fields', () => {
	it('finds the fields, help texts and agent states in the Go code', () => {
		expect(made.map((f) => f.key).sort()).toEqual([...keys.values()].sort());
		expect(made.length).toBeGreaterThanOrEqual(6);
		expect(helps.length).toBeGreaterThanOrEqual(2);
		expect(choices).toContain('Never connected');
	});

	for (const code of ['de', 'fr']) {
		it(`says every name, help text and agent state in ${code}`, () => {
			setStrings(code, 'ltr', lang(code));
			const english: string[] = [];
			for (const f of made) {
				const field = { key: f.key, kept_by: 'wazuh:wzc_a', label: f.label };
				if (fieldLabel(field) === f.label) english.push(`label ${f.key}: ${f.label}`);
				for (const help of helps)
					if (fieldHelp({ ...field, help }) === help) english.push(`help ${f.key}: ${help}`);
				if (f.key === 'wazuh_agent')
					for (const choice of choices)
						if (fieldChoiceLabel(field, choice) === choice) english.push(`choice ${choice}`);
			}
			expect(english).toEqual([]);
		});
	}

	it('keeps a name an administrator gave and fields nobody keeps', () => {
		setStrings('de', 'ltr', lang('de'));
		const kept = { key: 'wazuh_agent_version', kept_by: 'wazuh:wzc_a' };
		expect(fieldLabel({ ...kept, label: 'Agentenstand' })).toBe('Agentenstand');
		expect(fieldLabel({ ...kept, label: 'Wazuh agent version' })).toBe('Wazuh-Agentenversion');
		expect(fieldLabel({ ...kept, kept_by: '', label: 'Wazuh agent version' })).toBe('Wazuh agent version');
		expect(fieldHelp({ ...kept, help: 'Set by IT.' })).toBe('Set by IT.');
		expect(fieldChoiceLabel({ key: 'wazuh_agent', kept_by: '' }, 'Active')).toBe('Active');
	});
});
