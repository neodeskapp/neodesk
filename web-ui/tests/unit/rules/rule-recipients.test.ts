/**
 * The rule sheet's recipients: the mail addresses go with the rule as
 * notify_emails, the channels are PUT after it when they changed (for a
 * new rule with the id from the answer), and a rule that saved without
 * its channels says so and stays open, so that the next Save updates it.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import RuleSheet from '../../../src/routes/(console)/automation/RuleSheet.svelte';
import type { AlertRule } from '../../../src/lib/api/automation.ts';
import { session } from '../../../src/lib/state/session.svelte.ts';
import { dismissAll } from '../../../src/lib/ui/toasts.svelte.ts';

interface Call {
	method: string;
	path: string;
	body: unknown;
}
let calls: Call[] = [];
let putFails = false;
let channelList: unknown[] = [];

const json = (status: number, data: unknown) =>
	new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

beforeEach(() => {
	calls = [];
	putFails = false;
	channelList = [
		{ id: 't1', name: 'Ops', kind: 'slack', enabled: true },
		{ id: 't2', name: 'Phone', kind: 'ntfy', enabled: false }
	];
	session.permissions = ['server.config'];
	vi.stubGlobal('fetch', async (input: string, init: RequestInit = {}) => {
		const url = new URL(input, location.origin);
		const method = init.method ?? 'GET';
		const body = typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined;
		calls.push({ method, path: url.pathname, body });
		if (url.pathname === '/api/integrations/channels')
			return json(200, { success: true, data: { channels: channelList } });
		if (url.pathname === '/api/integrations/rule-channels/7' && method === 'GET')
			return json(200, { success: true, data: { rule_id: '7', channels: ['t1', 'gone'] } });
		if (url.pathname.startsWith('/api/integrations/rule-channels/') && method === 'PUT') {
			if (putFails) return json(400, { success: false, error: 'Unknown channel', code: 'invalid_channels' });
			return json(200, { success: true, data: { channels: (body as { channels: string[] }).channels } });
		}
		if (url.pathname === '/api/automation/rules' && method === 'POST')
			return json(201, { success: true, rule: { id: 42, name: 'x' } });
		return json(200, { success: true });
	});
});

afterEach(() => {
	cleanup();
	dismissAll();
	session.permissions = [];
	vi.unstubAllGlobals();
});

const writes = () => calls.filter((c) => c.method !== 'GET');

const rule: AlertRule = {
	id: '7',
	name: 'Offline',
	description: '',
	enabled: true,
	condition_type: 'offline_duration',
	condition_op: 'gte',
	condition_value: 600,
	severity: 'warning',
	scope_device_id: null,
	cooldown_seconds: 300,
	notify_emails: 'ops@x.de',
	condition_field: null,
	created_by: '',
	created_at: ''
};

describe('rule recipients', () => {
	test('a new rule sends its addresses, then PUTs the picked channels under the id from the answer', async () => {
		const user = userEvent.setup();
		const onsaved = vi.fn();
		render(RuleSheet, { rule: null, onclose: () => {}, onsaved });
		await user.type(screen.getByLabelText('automation.rule_name'), 'CPU');
		await user.type(screen.getByLabelText('automation.condition_value'), '90');
		await user.type(screen.getByLabelText('channels.rules.emails'), 'ops@x.de{Enter}oncall@y.de');
		await user.click(await screen.findByRole('checkbox', { name: 'Ops' }));
		await user.click(screen.getByRole('button', { name: 'automation.create_rule' }));
		await vi.waitFor(() => expect(onsaved).toHaveBeenCalled());
		expect(writes()).toEqual([
			{
				method: 'POST',
				path: '/api/automation/rules',
				body: expect.objectContaining({ name: 'CPU', notify_emails: 'ops@x.de, oncall@y.de' })
			},
			{ method: 'PUT', path: '/api/integrations/rule-channels/42', body: { channels: ['t1'] } }
		]);
	});

	test('a switched-off channel is marked; without channels the sheet links to the integrations', async () => {
		render(RuleSheet, { rule: null, onclose: () => {}, onsaved: () => {} });
		expect(await screen.findByRole('checkbox', { name: 'Phone' })).toHaveAccessibleDescription(
			'channels.pick.switched_off'
		);
		expect(screen.getByRole('checkbox', { name: 'Ops' })).toHaveAccessibleDescription('Slack');
		cleanup();
		channelList = [];
		render(RuleSheet, { rule: null, onclose: () => {}, onsaved: () => {} });
		expect(await screen.findByRole('link', { name: 'channels.pick.set_up' })).toHaveAttribute(
			'href',
			expect.stringContaining('/settings?tab=integrations')
		);
	});

	test('a bad address is named at the field and nothing is sent', async () => {
		const user = userEvent.setup();
		render(RuleSheet, { rule, onclose: () => {}, onsaved: () => {} });
		const field = screen.getByLabelText('channels.rules.emails');
		await user.clear(field);
		await user.type(field, 'ops@x.de, not an address');
		await user.click(screen.getByRole('button', { name: 'actions.save' }));
		expect(field).toHaveAttribute('aria-invalid', 'true');
		expect(writes()).toEqual([]);
	});

	test('unchanged channels are not sent; unticking a deleted one PUTs the rest', async () => {
		const user = userEvent.setup();
		const onsaved = vi.fn();
		render(RuleSheet, { rule, onclose: () => {}, onsaved });
		expect(await screen.findByRole('checkbox', { name: 'Ops' })).toBeChecked();
		const gone = screen.getByRole('checkbox', { name: 'channels.pick.deleted' });
		expect(gone).toBeChecked();
		await user.click(screen.getByRole('button', { name: 'actions.save' }));
		await vi.waitFor(() => expect(onsaved).toHaveBeenCalledTimes(1));
		expect(writes().map((c) => `${c.method} ${c.path}`)).toEqual(['PATCH /api/automation/rules/7']);
		expect(writes()[0]?.body).toMatchObject({ notify_emails: 'ops@x.de' });

		calls = [];
		await user.click(gone);
		await user.click(screen.getByRole('button', { name: 'actions.save' }));
		await vi.waitFor(() => expect(onsaved).toHaveBeenCalledTimes(2));
		expect(writes().map((c) => [c.method, c.path, c.body])).toEqual([
			['PATCH', '/api/automation/rules/7', expect.anything()],
			['PUT', '/api/integrations/rule-channels/7', { channels: ['t1'] }]
		]);
	});

	test('a rule saved without its channels says so, stays open, and the next Save updates it', async () => {
		const user = userEvent.setup();
		const onsaved = vi.fn();
		const onchanged = vi.fn();
		putFails = true;
		render(RuleSheet, { rule: null, onclose: () => {}, onsaved, onchanged });
		await user.type(screen.getByLabelText('automation.rule_name'), 'CPU');
		await user.type(screen.getByLabelText('automation.condition_value'), '90');
		await user.click(await screen.findByRole('checkbox', { name: 'Ops' }));
		await user.click(screen.getByRole('button', { name: 'automation.create_rule' }));
		expect(await screen.findByText(/channels\.rules\.channels_failed Unknown channel/)).toBeTruthy();
		expect(onsaved).not.toHaveBeenCalled();
		expect(onchanged).toHaveBeenCalled();

		putFails = false;
		calls = [];
		await user.click(screen.getByRole('button', { name: 'automation.create_rule' }));
		await vi.waitFor(() => expect(onsaved).toHaveBeenCalled());
		expect(writes().map((c) => `${c.method} ${c.path}`)).toEqual([
			'PATCH /api/automation/rules/42',
			'PUT /api/integrations/rule-channels/42'
		]);
	});
});
