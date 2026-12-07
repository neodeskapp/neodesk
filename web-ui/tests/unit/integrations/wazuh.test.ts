import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { Connection, EventTarget, Loopback, TestResult } from '#lib/api/wazuh.ts';
import {
	adminErrors,
	connectionBody,
	connectionErrors,
	connectionForm,
	emptyLogins,
	eventBody,
	eventBudgetLimit,
	eventErrors,
	eventForm,
	fileConfig,
	loginBody
} from '#lib/integrations/wazuh/forms.ts';
import {
	eventState,
	loopbackTone,
	pollLoopback,
	stageLabel,
	testDetails
} from '#lib/integrations/wazuh/results.ts';

const saved: Connection = {
	id: 'wzc_a',
	name: 'Office',
	scope: 'organization',
	org_id: 'a',
	enabled: true,
	sync: { agents: true, vulnerabilities: false, sca: false, inventory: false },
	agent_group: '',
	api_url: 'https://wazuh.example.com:55000',
	api_user: 'reader',
	api_password: true,
	indexer_url: 'https://wazuh.example.com:9200',
	indexer_user: 'indexer',
	indexer_password: true,
	ca_certs: '',
	dashboard_url: '',
	request_budget_count: 30,
	version: '',
	cluster_name: '',
	last_test_at: 0,
	last_test_ok: false,
	setup_objects: {},
	setup_running: false,
	orphaned: false
};

const target: EventTarget = {
	enabled: false,
	mode: 'file',
	events: [],
	include_file_names: false,
	custom_fields: false,
	request_budget_count: 20,
	effective_request_budget_count: 20,
	syslog_address: '',
	file_path: '/data/wazuh/neodesk.json',
	eligible_event_types: ['device.offline'],
	state: 'disabled',
	reason: '',
	last_loopback: null
};

const check = (state: Loopback['state'], stage: Loopback['stage']): Loopback => ({
	state,
	stage,
	message: state,
	delay_seconds: 0
});

describe('Wazuh connection form', () => {
	it('requires the selected organization and reader logins only for configured addresses', () => {
		const form = {
			...connectionForm(),
			scope: 'organization' as const,
			name: ' Office ',
			api_url: saved.api_url
		};
		expect(connectionErrors(form, null, 'manual')).toEqual({
			org_id: 'wazuh.organization_required',
			api_user: 'wazuh.user_required',
			api_password: 'wazuh.password_required'
		});
		Object.assign(form, { org_id: 'a', api_user: 'reader', api_password: 'pw' });
		expect(connectionErrors(form, null, 'manual')).toEqual({});
		expect(connectionBody(form, null, 'manual')).toMatchObject({
			scope: 'organization',
			org_id: 'a',
			name: 'Office',
			api_user: 'reader',
			api_password: 'pw'
		});
		expect(connectionBody(form, null, 'manual')).not.toHaveProperty('indexer_password');
		expect(connectionBody(form, null, 'setup')).not.toHaveProperty('api_password');
	});

	it('preserves stored credentials and scope, and resends the user when changing an address', () => {
		const form = connectionForm(saved);
		expect(connectionBody({ ...form, name: 'Site', org_id: 'b' }, saved, 'manual')).toEqual({ name: 'Site' });
		expect(connectionBody({ ...form, api_url: saved.api_url + '/' }, saved, 'manual')).toEqual({});
		form.api_url = 'https://second.example.com:55000';
		expect(connectionErrors(form, saved, 'manual')).toEqual({ api_password: 'wazuh.password_required' });
		expect(connectionErrors(form, saved, 'setup')).toEqual({ api_url: 'wazuh.change_address_manual' });
		form.api_password = 'new-password';
		expect(connectionBody(form, saved, 'manual')).toEqual({
			api_url: form.api_url,
			api_user: saved.api_user,
			api_password: form.api_password
		});
		expect(
			connectionErrors(form, { ...saved, setup_objects: { api: { role: { name: 'owned' } } } }, 'setup')
		).toEqual({});
	});

	it('keeps administrator credentials in the separate request and checks each supplied pair', () => {
		const logins = {
			...emptyLogins,
			api_user: ' admin ',
			api_password: ' once ',
			indexer_user: 'indexadmin'
		};
		expect(adminErrors(logins, true, 'create')).toEqual({ indexer_password: 'wazuh.password_required' });
		expect(adminErrors(emptyLogins, true, 'delete')).toEqual({});
		expect(loginBody(logins, false)).toEqual({ api_user: 'admin', api_password: ' once ' });
	});
});

describe('Wazuh event settings', () => {
	it('uses an empty subscription for all, and omits settings for a different mode', () => {
		const savedTarget = { ...target, events: ['device.offline'] };
		const form = {
			...eventForm(savedTarget),
			all: true,
			request_budget_count: '11',
			syslog_address: 'tcp://wazuh.example.com:514'
		};
		expect(eventBody(form, savedTarget)).toEqual({ events: [] });
		expect(eventBody({ ...form, mode: 'api' }, savedTarget)).toEqual({
			mode: 'api',
			events: [],
			request_budget_count: 11
		});
		expect(eventBody({ ...form, mode: 'syslog' }, savedTarget)).toEqual({
			mode: 'syslog',
			events: [],
			syslog_address: 'tcp://wazuh.example.com:514'
		});
	});

	it('reserves five requests, rejects encrypted syslog and prevents an empty selection', () => {
		const form = eventForm(target);
		expect(eventBudgetLimit(4)).toBe(0);
		expect(eventBudgetLimit(60)).toBe(30);
		expect(eventErrors({ ...form, mode: 'api', request_budget_count: '6' }, target, 10)).toEqual({
			request_budget_count: 'wazuh.event_budget_error'
		});
		expect(eventErrors({ ...form, mode: 'api' }, target, 10)).toEqual({});
		expect(
			eventErrors(
				{ ...form, mode: 'syslog', syslog_address: 'tls://wazuh.example.com', all: false },
				target,
				30
			)
		).toEqual({ syslog_address: 'wazuh.syslog_address_error', events: 'wazuh.select_events' });
		expect(fileConfig('/data/a&b/neodesk.json')).toContain('<location>/data/a&amp;b/neodesk.json</location>');
		// Without it a restarted agent skips what was written while it was down
		expect(fileConfig('/data/neodesk.json')).toContain('<only-future-events>no</only-future-events>');
	});
});

describe('Wazuh test results', () => {
	it('labels every connection stage defined by the server in every shipped language', () => {
		const root = resolve(__dirname, '../../../../neodesk-server/console');
		const go = readFileSync(resolve(root, 'wazuh/check.go'), 'utf8');
		const stages = [...go.matchAll(/^\s*Stage\w+\s*= "([^"]+)"$/gm)].map(([, id]) => id);
		expect(stages.length).toBeGreaterThan(0);
		expect(Object.keys(stageLabel).sort()).toEqual(stages.sort());

		const langDir = resolve(root, 'static/files/lang');
		for (const file of readdirSync(langDir).filter((name) => name.endsWith('.json'))) {
			const strings = JSON.parse(readFileSync(resolve(langDir, file), 'utf8'));
			for (const key of Object.values(stageLabel)) {
				const label = key.split('.').reduce((value, part) => value?.[part], strings);
				expect(label, `${file}: ${key}`).toBeTypeOf('string');
				expect(label.trim(), `${file}: ${key}`).not.toBe('');
			}
		}
	});
	it('keeps stage order, warning text, denied resources and hidden counts', () => {
		const result: TestResult = {
			ok: false,
			stored: true,
			tested_at: 0,
			stages: [
				{ id: 'api.reachable', state: 'ok', message: 'Reached.' },
				{ id: 'api.version', state: 'warning', message: 'Untested version.' },
				{ id: 'api.permission', subject: 'agent:read', state: 'failed', message: 'Permission denied.' }
			],
			missing_permissions: [
				{ action: 'agent:read', resource: 'agent:id:*', purpose: 'Read agents', denied: ['agent:id:007'] }
			],
			unreadable_indices: ['wazuh-alerts-*'],
			hidden_values: ['cluster', 'node']
		};
		const report = testDetails(result);
		expect(report.stages.map(({ label, tone }) => [label, tone])).toEqual([
			['wazuh.stage_api_address', 'good'],
			['wazuh.version', 'warning'],
			['wazuh.stage_api_permission', 'danger']
		]);
		expect(report.warnings.map(({ message }) => message)).toEqual(['Untested version.']);
		expect(report.permissions[0]?.denied).toEqual(['agent:id:007']);
		expect(report.unreadableIndices).toEqual(['wazuh-alerts-*']);
		expect(report.hiddenCount).toBe(2);
	});

	it('polls pending until a terminal result and stops if a settings change clears it', async () => {
		const initial = check('pending', 'queued');
		const pending = check('pending', 'delivery');
		const found = check('found', 'complete');
		const stopped = { ...target, last_loopback: null };
		const read = vi
			.fn()
			.mockResolvedValueOnce({ ...target, last_loopback: pending })
			.mockResolvedValueOnce({ ...target, last_loopback: found });
		const update = vi.fn();
		const signal = new AbortController().signal;
		await expect(pollLoopback(initial, read, update, signal, 0)).resolves.toEqual(found);
		expect(read).toHaveBeenCalledTimes(2);
		expect(update.mock.calls.map(([next]) => next.last_loopback.stage)).toEqual(['delivery', 'complete']);
		read.mockResolvedValueOnce(stopped);
		await expect(pollLoopback(initial, read, update, signal, 0)).resolves.toBeNull();
		expect(update).toHaveBeenLastCalledWith(stopped);
	});

	it('stops polling when the test event is not found', async () => {
		const result = check('not_found', 'pipeline');
		const read = vi.fn().mockResolvedValue({ ...target, last_loopback: result });
		const update = vi.fn();
		await expect(
			pollLoopback(check('pending', 'queued'), read, update, new AbortController().signal, 0, 1000)
		).resolves.toEqual(result);
		expect(read).toHaveBeenCalledTimes(1);
		expect(update).toHaveBeenCalledOnce();
	});

	it('limits polling even when a read is still in flight', async () => {
		vi.useFakeTimers();
		try {
			const pending = check('pending', 'delivery');
			const read = vi.fn(
				(signal: AbortSignal) =>
					new Promise<EventTarget>((_, reject) => {
						signal.addEventListener('abort', () => reject(signal.reason), { once: true });
					})
			);
			const update = vi.fn();
			const finished = pollLoopback(pending, read, update, new AbortController().signal, 2, 10);
			await vi.advanceTimersByTimeAsync(10);
			await expect(finished).resolves.toEqual(pending);
			expect(read).toHaveBeenCalledOnce();
			expect(read.mock.calls[0]?.[0].aborted).toBe(true);
			expect(update).not.toHaveBeenCalled();
		} finally {
			vi.useRealTimers();
		}
	});

	it('uses the right tone for each test event state', () => {
		expect(loopbackTone).toEqual({
			pending: 'waiting',
			not_checked: 'neutral',
			not_sent: 'danger',
			indexer_unreadable: 'danger',
			not_found: 'warning',
			found: 'good'
		});
	});

	it('cancels the delay or an in-flight read when closing the connection', async () => {
		const ctrl = new AbortController();
		const read = vi.fn();
		const update = vi.fn();
		const pending = pollLoopback(check('pending', 'queued'), read, update, ctrl.signal);
		ctrl.abort();
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(read).not.toHaveBeenCalled();

		const inFlight = new AbortController();
		read.mockImplementationOnce(async () => {
			inFlight.abort();
			return { ...target, last_loopback: check('found', 'complete') };
		});
		await expect(
			pollLoopback(check('pending', 'queued'), read, update, inFlight.signal, 0)
		).rejects.toMatchObject({ name: 'AbortError' });
		expect(update).not.toHaveBeenCalled();
	});

	it('lets the server report that a mode is unavailable ahead of an old successful check', () => {
		const last_loopback = check('found', 'complete');
		expect(eventState({ ...target, state: 'unsupported', last_loopback })).toBe('wazuh.events_unavailable');
		expect(eventState({ ...target, state: 'disabled', last_loopback })).toBe('auditforward.state_off');
		expect(eventState({ ...target, state: 'ready', last_loopback })).toBe('wazuh.loopback_found');
	});
});
