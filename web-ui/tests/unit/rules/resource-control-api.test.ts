import { afterEach, describe, expect, test, vi } from 'vitest';
import { getDeviceRules } from '../../../src/lib/api/resourceControl.ts';
import { rcValuesFrom } from '../../../src/lib/rules/resourceControl.ts';

function reply(status: number, body: unknown) {
	return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

afterEach(() => vi.unstubAllGlobals());

describe('a device rules answer (#384)', () => {
	test('policy null is no rules, so the sheet says none are saved', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => reply(200, { device_id: 'PC1', policy: null, sources: {}, updated_at: '' }))
		);
		expect(await getDeviceRules('PC1')).toBeNull();
	});

	test('the rules under policy are the ones the editor shows', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () =>
				reply(200, {
					device_id: 'PC1',
					policy: { usb: { storage_policy: 'blocked', whitelist: [], audit_log: false } },
					sources: { usb: 'default' },
					updated_at: '2026-12-02T10:00:00Z'
				})
			)
		);
		const rules = await getDeviceRules('PC1');
		expect(rules).not.toBeNull();
		expect(rcValuesFrom(rules).usb).toEqual({ storage_policy: 'blocked', whitelist: [], audit_log: false });
	});

	test('a device the server does not know is no rules too', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => reply(404, { error: 'Device not found' }))
		);
		expect(await getDeviceRules('PC9')).toBeNull();
	});
});
