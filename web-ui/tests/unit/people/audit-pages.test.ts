/**
 * The audit log tab loads up to 2,000 entries, but the server answers at
 * most 500 a call: listAuditLog reads on with offset until it has them all
 * or a call answers fewer.
 */
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { listAuditLog } from '../../../src/lib/api/audit.ts';

let calls: string[];
let total: number;

beforeEach(() => {
	calls = [];
	total = 1234;
	vi.stubGlobal('fetch', (url: string) => {
		calls.push(url);
		const q = new URL(url, 'http://x').searchParams;
		const limit = Math.min(Number(q.get('limit')), 500);
		const offset = Number(q.get('offset') ?? 0);
		const ids = Array.from(
			{ length: Math.max(0, Math.min(limit, total - offset)) },
			(_, i) => total - offset - i
		);
		const data = ids.map((id) => ({ id, action: 'settings_changed', details: `entry ${id}` }));
		return Promise.resolve(
			new Response(JSON.stringify({ success: true, data }), {
				headers: { 'content-type': 'application/json' }
			})
		);
	});
});
afterEach(() => vi.unstubAllGlobals());

test('reads past the first 500 entries until a call answers fewer', async () => {
	const rows = await listAuditLog(2000);
	expect(rows).toHaveLength(1234);
	expect(rows[0]?.id).toBe(1234);
	expect(rows.at(-1)?.id).toBe(1);
	expect(calls.map((u) => new URL(u, 'http://x').search)).toEqual([
		'?limit=500&offset=0',
		'?limit=500&offset=500',
		'?limit=500&offset=1000'
	]);
});

test('stops at the limit', async () => {
	total = 5000;
	const rows = await listAuditLog(2000);
	expect(rows).toHaveLength(2000);
	expect(calls).toHaveLength(4);
});

test('keeps an entry once when new ones push it into the next call', async () => {
	total = 700;
	let first = true;
	vi.stubGlobal('fetch', (url: string) => {
		calls.push(url);
		const offset = Number(new URL(url, 'http://x').searchParams.get('offset') ?? 0);
		// Two entries came in after the first call: the second starts two entries early
		const top = first ? 700 : 702 - offset;
		first = false;
		const n = Math.max(0, Math.min(500, top));
		const data = Array.from({ length: n }, (_, i) => ({ id: top - i, action: 'a', details: '' }));
		return Promise.resolve(
			new Response(JSON.stringify({ success: true, data }), {
				headers: { 'content-type': 'application/json' }
			})
		);
	});
	const rows = await listAuditLog(2000);
	const ids = rows.map((r) => r.id);
	expect(new Set(ids).size).toBe(ids.length);
	expect(ids.at(-1)).toBe(1);
});
