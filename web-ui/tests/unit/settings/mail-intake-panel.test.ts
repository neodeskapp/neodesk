/**
 * Settings, Email, "Tickets by email": the list says when mails to the
 * senders can't go out and shows what the mail server said when a read
 * failed; a mailbox opens in its sheet, where the port follows the
 * security and a save sends the stored password's mask back unchanged.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import MailIntakePanel from '../../../src/lib/settings/tabs/MailIntakePanel.svelte';
import MailboxSheet from '../../../src/lib/settings/tabs/MailboxSheet.svelte';

const MAILBOX = {
	id: 'mbx_1',
	name: 'Support',
	address: 'support@example.com',
	host: 'imap.example.com',
	port: 993,
	security: 'tls',
	tls_verify: true,
	username: 'support@example.com',
	password: '********',
	folder: 'INBOX',
	enabled: true,
	confirm: true,
	priority: 'medium',
	category: 'general',
	last_poll_at: '2026-11-29T10:00:00Z',
	last_ok_at: '',
	last_error: 'NO [AUTHENTICATIONFAILED] Invalid credentials'
};

let LOG: unknown[] = [];
let sent: { url: string; method: string; body: unknown }[] = [];

beforeEach(() => {
	sent = [];
	LOG = [];
	vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
		const method = init?.method ?? 'GET';
		sent.push({ url: String(url), method, body: init?.body ? JSON.parse(String(init.body)) : null });
		const json = (data: unknown) =>
			new Response(JSON.stringify({ success: true, data }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' }
			});
		if (String(url).endsWith('/log?limit=100')) return json({ messages: LOG });
		if (method === 'PATCH') return json(MAILBOX);
		return json({ mailboxes: [MAILBOX] });
	});
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('the list', () => {
	test('without a mail server it says the senders get no mails', async () => {
		render(MailIntakePanel, { smtpReady: false });
		await vi.waitFor(() => expect(screen.queryByText('Support')).not.toBeNull());
		expect(screen.queryByText('mailintake.no_smtp')).not.toBeNull();
	});

	test('with one there is no such notice, and a failed read shows the mail server words', async () => {
		render(MailIntakePanel, { smtpReady: true });
		await vi.waitFor(() => expect(screen.queryByText('Support')).not.toBeNull());
		expect(screen.queryByText('mailintake.no_smtp')).toBeNull();
		expect(screen.queryByText('mailintake.state_error')).not.toBeNull();
		expect(screen.queryByText('NO [AUTHENTICATIONFAILED] Invalid credentials')).not.toBeNull();
	});
});

describe('the sheet', () => {
	const props = { onclose: () => {}, onchanged: () => {}, ondeleted: () => {} };

	test('the port follows the security until someone types one', async () => {
		render(MailboxSheet, { ...props, mailbox: null });
		const port = screen.getByLabelText('mailintake.port') as HTMLInputElement;
		const security = screen.getByLabelText('mailintake.security') as HTMLSelectElement;
		expect(port.value).toBe('993');
		await fireEvent.change(security, { target: { value: 'starttls' } });
		expect(port.value).toBe('143');
		await fireEvent.input(port, { target: { value: '10143' } });
		await fireEvent.change(security, { target: { value: 'tls' } });
		expect(port.value).toBe('10143');
	});

	test('the log names the mail, who sent it, what became of it with a link to its ticket, and why', async () => {
		LOG = [
			{
				id: 'a',
				direction: 'in',
				ticket_id: 12,
				address: 'erika@example.org',
				subject: 'VPN',
				outcome: 'ticket',
				reason: '',
				at: '2026-11-29T10:00:00Z'
			},
			{
				id: 'b',
				direction: 'out',
				ticket_id: 12,
				address: 'erika@example.org',
				subject: '[#12] VPN',
				outcome: 'sent',
				reason: 'confirm',
				at: '2026-11-29T10:00:01Z'
			}
		];
		render(MailboxSheet, {
			...props,
			mailbox: { ...MAILBOX, created_by: '', created_at: '', updated_at: '' } as never
		});
		await vi.waitFor(() => expect(screen.queryByText('[#12] VPN')).not.toBeNull());
		expect(screen.queryByText('mailintake.mail_from')).not.toBeNull();
		expect(screen.queryByText('mailintake.mail_to')).not.toBeNull();
		expect(screen.queryByText('mailintake.sent_confirm')).not.toBeNull();
		const links = screen.getAllByRole('link', { name: '#12' });
		expect(links.map((a) => a.getAttribute('href'))).toEqual(['/tickets?ticket=12', '/tickets?ticket=12']);
	});

	test('saving a stored mailbox sends the mask back, which keeps the password', async () => {
		render(MailboxSheet, {
			...props,
			mailbox: { ...MAILBOX, created_by: '', created_at: '', updated_at: '' } as never
		});
		const name = screen.getByLabelText(/mailintake\.name/) as HTMLInputElement;
		await fireEvent.input(name, { target: { value: 'Helpdesk' } });
		await fireEvent.click(screen.getByRole('button', { name: 'actions.save' }));
		await vi.waitFor(() => expect(sent.some((r) => r.method === 'PATCH')).toBe(true));
		const patch = sent.find((r) => r.method === 'PATCH')!;
		expect(patch.url).toBe('/api/integrations/mail-intake/mailboxes/mbx_1');
		expect(patch.body).toMatchObject({ name: 'Helpdesk', password: '********', port: 993, security: 'tls' });
	});
});
