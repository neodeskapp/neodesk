import { describe, expect, it } from 'vitest';
import { stateStatuses } from '#lib/api/wazuh-state.ts';
import {
	fieldChanges,
	listQuery,
	listOffset,
	referenceLinks,
	stateView
} from '#lib/integrations/wazuh/device-state.ts';

describe('Wazuh device state', () => {
	it('gives each server state exactly one view and reserves setup instructions for administrators', () => {
		const views = stateStatuses.map((status) => stateView(status, true));
		expect(views).toEqual([
			'data',
			'sync_disabled',
			'no_indexer_login',
			'version_unknown',
			'unsupported_version',
			'manager_agent',
			'manager_unknown',
			'awaiting_sync',
			'index_missing',
			'no_scan',
			'not_linked',
			'connection_required',
			'policy_missing',
			'link_changed',
			'error'
		]);
		expect(stateView('sync_disabled', false)).toBe('hidden');
		expect(stateView('index_missing', false)).toBe('hidden');
		expect(stateView('connection_required', false)).toBe('connection_required');
		expect(stateView('link_changed', false)).toBe('link_changed');
	});

	it('maps selected device fields and requires disclosure only for newly added state fields', () => {
		expect(fieldChanges([], ['agents'])).toEqual({
			add: ['wazuh_agent', 'wazuh_agent_version'],
			release: [],
			disclose: false
		});
		expect(fieldChanges(['wazuh_agent', 'wazuh_sca_score'], ['agents', 'sca', 'serial'])).toEqual({
			add: ['wazuh_agent_version', 'wazuh_serial_number'],
			release: [],
			disclose: true
		});
		expect(fieldChanges(['wazuh_critical_vulnerabilities', 'wazuh_sca_score'], ['sca'])).toEqual({
			add: [],
			release: ['wazuh_critical_vulnerabilities'],
			disclose: false
		});
	});

	it('submits one list page for the chosen connection and resets when a filter is applied', () => {
		expect(
			listQuery({ kind: 'vulnerabilities' }, 'second', 25, { severity: 'critical', search: ' CVE-2026 ' })
		).toEqual({ connection_id: 'second', offset: 25, limit: 25, severity: 'critical', search: 'CVE-2026' });
		expect(listQuery({ kind: 'sca', policy: 'baseline' }, 'first', 0, { result: 'not_applicable' })).toEqual({
			connection_id: 'first',
			offset: 0,
			limit: 25,
			result: 'not_applicable'
		});
		expect(listOffset({ offset: 25, limit: 25, has_more: true }, 1)).toBe(50);
		expect(listOffset({ offset: 25, limit: 25, has_more: false }, 1)).toBe(25);
		expect(listOffset({ offset: 25, limit: 25, has_more: false }, -1)).toBe(0);
	});

	it('renders up to four valid external HTTPS references', () => {
		const urls = ['https://a.example/1', 'https://a.example/2', 'https://b.example/3', 'https://c.example/4'];
		expect(
			referenceLinks([
				'http://a.example',
				'javascript:alert(1)',
				'//a.example',
				'https://user@a.example',
				urls[0]!,
				...urls,
				'https://a.example/5'
			])
		).toEqual(urls);
	});
});
