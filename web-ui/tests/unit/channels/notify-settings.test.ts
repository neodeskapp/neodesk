/**
 * Notification channels on the help request mail settings (Billing) and
 * the chat settings: ticked are the channels whose events hold the type;
 * Save PATCHes only the channels whose tick changed, adding or removing
 * just that type; the forms show the field only with server.config.
 */
import { cleanup, render, screen, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const chatApi = vi.hoisted(() => ({
	loadServerSettings: vi.fn(async () => ({ mail_after_minutes: 15, mail_preview: true, computers: true })),
	saveServerSettings: vi.fn(async () => undefined)
}));
vi.mock('../../../src/lib/chat/api.ts', () => chatApi);

import BillingSettings from '../../../src/routes/(console)/billing/BillingSettings.svelte';
import ChatServerDialog from '../../../src/lib/chat/ChatServerDialog.svelte';
import { Subscriptions } from '../../../src/lib/channels/subscriptions.svelte.ts';
import { session } from '../../../src/lib/state/session.svelte.ts';
import { dismissAll } from '../../../src/lib/ui/toasts.svelte.ts';

interface Call {
	method: string;
	path: string;
	body: unknown;
}
let calls: Call[] = [];
let patchFails = false;
let targets: { id: string; name: string; kind: string; enabled: boolean; events: string[] | null }[] = [];

const json = (status: number, data: unknown) =>
	new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

beforeEach(() => {
	calls = [];
	patchFails = false;
	targets = [
		{ id: 'a', name: 'Ops', kind: 'slack', enabled: true, events: ['alert.raised', 'chat.waiting'] },
		{ id: 'b', name: 'Desk', kind: 'teams', enabled: true, events: ['help_request.opened'] },
		{ id: 'c', name: 'Phone', kind: 'ntfy', enabled: true, events: null }
	];
	session.permissions = ['server.config', 'billing.manage'];
	chatApi.saveServerSettings.mockClear();
	Element.prototype.scrollIntoView = () => {};
	vi.stubGlobal('fetch', async (input: string, init: RequestInit = {}) => {
		const url = new URL(input, location.origin);
		const method = init.method ?? 'GET';
		const body = typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined;
		calls.push({ method, path: url.pathname + url.search, body });
		if (url.pathname === '/api/integrations/targets') return json(200, { success: true, data: { targets } });
		if (url.pathname.startsWith('/api/integrations/targets/') && method === 'PATCH')
			return patchFails ? json(400, { success: false, error: 'No' }) : json(200, { success: true, data: {} });
		if (url.pathname.endsWith('/email-config'))
			return json(200, { config: method === 'GET' ? { help_requests_enabled: true } : body });
		if (url.pathname.endsWith('/billing/rules')) return json(200, { rules: {} });
		return json(200, { configured: true });
	});
});

afterEach(() => {
	cleanup();
	dismissAll();
	session.permissions = [];
	vi.unstubAllGlobals();
});

const patches = () => calls.filter((c) => c.method === 'PATCH').map((c) => [c.path, c.body]);

describe('subscriptions', () => {
	test('loading asks for the channel kinds; saving twice sends only the second change', async () => {
		const subs = new Subscriptions('chat.waiting');
		expect(await subs.load()).toEqual(['a']);
		expect(subs.channels?.map((c) => c.name)).toEqual(['Desk', 'Ops', 'Phone']);
		expect(calls[0]?.path).toBe(
			'/api/integrations/targets?kind=slack%2Cteams%2Cdiscord%2Cntfy%2Cgotify%2Cpushover'
		);
		await subs.save(['a', 'c']);
		expect(patches()).toEqual([['/api/integrations/targets/c', { events: ['chat.waiting'] }]]);
		calls = [];
		await subs.save(['c']);
		expect(patches()).toEqual([['/api/integrations/targets/a', { events: ['alert.raised'] }]]);
	});
});

describe('chat settings', () => {
	test('ticking and unticking PATCHes just chat.waiting of those channels', async () => {
		const user = userEvent.setup();
		render(ChatServerDialog, { onclose: () => {} });
		const group = await screen.findByTestId('chat-channels');
		expect(within(group).getByRole('checkbox', { name: 'Ops' })).toBeChecked();
		expect(within(group).getByRole('checkbox', { name: 'Desk' })).not.toBeChecked();
		await user.click(within(group).getByRole('checkbox', { name: 'Ops' }));
		await user.click(within(group).getByRole('checkbox', { name: 'Phone' }));
		await user.click(screen.getByRole('button', { name: 'actions.save' }));
		await vi.waitFor(() => expect(patches()).toHaveLength(2));
		expect(patches()).toEqual([
			['/api/integrations/targets/a', { events: ['alert.raised'] }],
			['/api/integrations/targets/c', { events: ['chat.waiting'] }]
		]);
		// Only the channels changed: the chat settings are not written
		expect(chatApi.saveServerSettings).not.toHaveBeenCalled();
	});

	test('when the channels fail after the settings saved, the dialog says so', async () => {
		const user = userEvent.setup();
		patchFails = true;
		render(ChatServerDialog, { onclose: () => {} });
		await user.click(await screen.findByRole('checkbox', { name: /Mail when a person waits for an answer/ }));
		await user.click(screen.getByRole('checkbox', { name: 'Desk' }));
		await user.click(screen.getByRole('button', { name: 'actions.save' }));
		expect(await screen.findByRole('alert')).toHaveTextContent('channels.notify.not_saved No');
		expect(chatApi.saveServerSettings).toHaveBeenCalled();
	});

	test('without server.config there is no channel field', async () => {
		session.permissions = [];
		render(ChatServerDialog, { onclose: () => {} });
		await screen.findByRole('checkbox', { name: /Mail when a person waits for an answer/ });
		expect(screen.queryByTestId('chat-channels')).toBeNull();
		expect(calls.some((c) => c.path.startsWith('/api/integrations'))).toBe(false);
	});
});

describe('help request settings', () => {
	test('ticking a channel PATCHes help_request.opened onto its events', async () => {
		const user = userEvent.setup();
		render(BillingSettings, { open: true, canManage: true });
		const group = await screen.findByTestId('help-request-channels');
		expect(within(group).getByRole('checkbox', { name: 'Desk' })).toBeChecked();
		await user.click(within(group).getByRole('checkbox', { name: 'Ops' }));
		const bar = screen.getByRole('region', { name: 'Unsaved changes' });
		expect(bar.textContent).toContain('channels.notify.label');
		await user.click(within(bar).getByRole('button', { name: 'commercialization.notifications.save' }));
		await vi.waitFor(() => expect(patches()).toHaveLength(1));
		expect(patches()).toEqual([
			['/api/integrations/targets/a', { events: ['alert.raised', 'chat.waiting', 'help_request.opened'] }]
		]);
		expect(calls.some((c) => c.method === 'PUT')).toBe(false);
	});
});
