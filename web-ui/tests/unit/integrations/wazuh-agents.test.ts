import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Connection } from '#lib/api/wazuh.ts';
import { describe, expect, it } from 'vitest';
import type { PanelDevice } from '#lib/devices/panel-logic.ts';
import { panelTabs } from '#lib/devices/panel-logic.ts';
import { addable, defaultBoard } from '#lib/dashboard/model.ts';
import {
	agentFilters,
	coverageHref,
	coverageConnection,
	conflictingSuggestions,
	applySuggestionOutcomes,
	suggestionReasons,
	wazuhDashboardHref
} from '#lib/integrations/wazuh/agents.ts';

const device = { id: '900100001' } as PanelDevice;
const canRead = (permission: string) => permission === 'device.security_view';

describe('Wazuh agents', () => {
	it('includes Security when the device has an applicable agent sync and permission', () => {
		expect(panelTabs(device, canRead, false, true)).toContain('security');
		expect(panelTabs(device, canRead, false, false)).not.toContain('security');
		expect(panelTabs(device, () => false, false, true)).not.toContain('security');
		expect(panelTabs({ ...device, soft_deleted: true }, canRead, false, true)).not.toContain('security');
	});

	it('offers the coverage widget only with sync and both route permissions', () => {
		const board = defaultBoard('Overview');
		const hasWidget = (permissions: (permission: string) => boolean, available: boolean) =>
			addable(board, permissions, available).some((kind) => kind.type === 'wazuh-coverage');
		expect(hasWidget(() => true, true)).toBe(true);
		expect(hasWidget(() => true, false)).toBe(false);
		expect(hasWidget(canRead, true)).toBe(false);
		expect(hasWidget((permission) => permission === 'server.config', true)).toBe(false);
	});

	it('uses the first eligible connection by default and respects a saved selection', () => {
		const first = { id: 'a', name: 'First' } as Connection;
		const second = { id: 'b', name: 'Second' } as Connection;
		expect(coverageConnection([first, second], undefined)).toBe(first);
		expect(coverageConnection([first, second], 'b')).toBe(second);
		expect(coverageConnection([first, second], 'removed')).toBeUndefined();
	});

	it('marks both candidates per agent and both claims per device', () => {
		const pair = (agent_id: string, device_id: string) => ({ agent_id, device_id });
		expect(
			conflictingSuggestions([pair('a', '1'), pair('a', '2'), pair('b', '3'), pair('c', '3'), pair('d', '4')])
		).toEqual(new Set(['a:1', 'a:2', 'b:3', 'c:3']));
	});

	it('maps coverage links to agent filters, keeps permitted values and drops invalid ones', () => {
		const url = new URL(coverageHref('conn/7', 'never_connected'), 'https://example.test');
		expect(url.searchParams.get('connection')).toBe('conn/7');
		expect(agentFilters(url.searchParams)).toMatchObject({ status: 'never_connected' });
		expect(
			agentFilters(
				new URLSearchParams({
					status: 'pending,invalid,pending',
					linked: 'no',
					outdated: 'script',
					gone: 'all',
					search: ' hôte '
				})
			)
		).toEqual({ status: 'pending', linked: 'no', outdated: undefined, gone: 'all', search: 'hôte' });
		expect(new URL(coverageHref('', 'without_agent'), 'https://example.test').searchParams.get('view')).toBe(
			'devices'
		);
	});

	it('shows matching name, label and network evidence in order', () => {
		expect(suggestionReasons(['host_name', 'label', 'mac', 'address', 'short_name'])).toEqual([
			'label',
			'host_name',
			'short_name',
			'address',
			'mac'
		]);
		expect(suggestionReasons(['address', 'neodesk_name'])).toEqual(['neodesk_name', 'address']);
		expect(suggestionReasons(['future_reason'])).toEqual(['unknown']);
		expect(suggestionReasons(['label', 'device_report'])).toEqual(['device_report', 'label']);
	});

	it('names every reason the server can give a suggestion in every language', () => {
		// The Reason... constants of the server's links.go are the reasons a
		// suggestion can carry; one the console doesn't know shows as unknown
		const server = resolve(__dirname, '../../../../neodesk-server/console');
		const go = readFileSync(resolve(server, 'wazuh/links.go'), 'utf8');
		const reasons = [...go.matchAll(/^\s*Reason\w+\s*=\s*"([a-z_]+)"$/gm)].map(([, id]) => id ?? '');
		expect(reasons).toContain('device_report');
		expect(reasons.filter((id) => suggestionReasons([id])[0] !== id)).toEqual([]);
		const langDir = resolve(server, 'static/files/lang');
		const files = readdirSync(langDir).filter((name) => name.endsWith('.json'));
		expect(files).toHaveLength(26);
		const missing = files.flatMap((file) => {
			const words = JSON.parse(readFileSync(resolve(langDir, file), 'utf8')).wazuh_agents;
			return reasons.filter((id) => !words?.[`reason_${id}`]?.trim()).map((id) => `${file}: ${id}`);
		});
		expect(missing).toEqual([]);
	});

	it('opens the agent in a dashboard installed at a subpath and rejects unsafe addresses', () => {
		expect(wazuhDashboardHref('https://wazuh.example/ops/app/wz-home#/home', '001')).toBe(
			'https://wazuh.example/ops/app/endpoints-summary#/agents?tab=welcome&agent=001'
		);
		expect(wazuhDashboardHref('javascript:alert(1)', '001')).toBe('');
	});

	it('removes each successful bulk confirmation and preserves row-level conflicts', () => {
		const first = { agent_id: '003', device_id: '900100001' };
		const conflict = { agent_id: '008', device_id: '900100004' };
		const waiting = { agent_id: '010', device_id: '900100009' };
		expect(
			applySuggestionOutcomes(
				[first, conflict, waiting],
				[first, conflict],
				[
					{ ...conflict, outcome: 'conflict' },
					{ ...first, outcome: 'confirmed' }
				]
			)
		).toEqual({ rows: [conflict, waiting], failures: { '008:900100004': 'conflict' }, completed: 1 });
	});
});
