import { afterEach, describe, expect, test, vi } from 'vitest';
import {
	importValues,
	presetBody,
	presetFields,
	presetText,
	type FieldDef
} from '../../../src/lib/api/deviceFieldTransfer.ts';

const field = (key: string, org_id = ''): FieldDef =>
	({
		id: key.length,
		key,
		label: key,
		type: 'text',
		org_id,
		required: false,
		restricted: false,
		multiple: false,
		choices: []
	}) as FieldDef;

describe('device field presets of a token', () => {
	test("a token offers the server's fields and its own organization's", () => {
		const fields = [field('customer'), field('acme_site', 'acme'), field('globex_room', 'globex')];
		expect(presetFields(fields, 'acme').map((f) => f.key)).toEqual(['customer', 'acme_site']);
		expect(presetFields(fields, '').map((f) => f.key)).toEqual(['customer']);
	});

	test('every shown field is sent: its text, or null for no preset', () => {
		const shown = [field('customer'), field('tier'), field('site')];
		expect(presetBody(shown, { customer: ' Acme ', tier: '', other: 'x' })).toEqual({
			customer: 'Acme',
			tier: null,
			site: null
		});
		expect(presetBody([], { customer: 'Acme' })).toBeUndefined();
	});

	test('a preset shows as text: several choices joined by "; "', () => {
		expect(presetText(['Gold', 'Silver'])).toBe('Gold; Silver');
		expect(presetText(true)).toBe('true');
		expect(presetText(12.5)).toBe('12.5');
		expect(presetText(null)).toBe('');
	});
});

describe('the CSV import', () => {
	afterEach(() => vi.unstubAllGlobals());

	test('a dry run sends the file with dry_run, the import with the plan id', async () => {
		const seen: { url: string; file: unknown }[] = [];
		vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
			seen.push({ url, file: (init.body as FormData).get('file') });
			return new Response(
				JSON.stringify({
					success: true,
					data: { rows: null, unknown_columns: ['price'], plan_id: 'abc', changes: 2 }
				}),
				{ status: 200, headers: { 'Content-Type': 'application/json' } }
			);
		});
		const file = new File(['id,customer\nPC1,Acme\n'], 'v.csv', { type: 'text/csv' });
		const plan = await importValues(file, { dryRun: true });
		expect(plan.rows).toEqual([]);
		expect(plan.unknown_columns).toEqual(['price']);
		await importValues(file, { skipBadRows: true, planId: plan.plan_id });
		expect(seen.map((s) => s.url)).toEqual([
			'/api/device-fields/import?dry_run=true',
			'/api/device-fields/import?skip_bad_rows=true&plan_id=abc'
		]);
		expect(seen[0]?.file).toBeInstanceOf(File);
	});
});
