/**
 * Tickets by email (Settings, Email): what the console reads from the
 * mail intake's routes, what a mailbox's last read says, how the port
 * follows the security, and the words for what became of a mail and of
 * a poll, in the English texts of the language file.
 */
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest';
import * as v from 'valibot';
import {
	MailboxSchema,
	listMailboxes,
	mailboxLog,
	refusedField,
	runMailbox,
	testMailbox
} from '../../../src/lib/api/mail-intake.ts';
import { ApiError } from '../../../src/lib/api/client.ts';
import { setStrings } from '../../../src/lib/i18n/i18n.svelte.ts';
import {
	checkText,
	mailboxState,
	outcomeText,
	portFor,
	reasonText,
	runText
} from '../../../src/lib/settings/mail-intake.ts';

const langDir = path.resolve(__dirname, '../../../../neodesk-server/console/static/files/lang');
const en = JSON.parse(fs.readFileSync(path.join(langDir, 'en.json'), 'utf8'));

beforeAll(() => setStrings('en', 'ltr', en));
afterAll(() => setStrings('en', 'ltr', {}));
afterEach(() => vi.unstubAllGlobals());

function answer(body: unknown, status = 200) {
	const calls: { url: string; method: string }[] = [];
	vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
		calls.push({ url: String(url), method: init?.method ?? 'GET' });
		return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
	});
	return calls;
}

const VIEW = {
	id: 'mbx_1',
	name: 'Support',
	address: 'support@example.com',
	host: 'imap.example.com',
	port: 143,
	security: 'starttls',
	tls_verify: false,
	username: 'support@example.com',
	password: '********',
	folder: 'INBOX',
	enabled: true,
	confirm: false,
	priority: 'high',
	category: 'network',
	last_poll_at: '2026-11-29T10:00:00Z',
	last_ok_at: '2026-11-29T09:59:00Z',
	last_error: 'NO [AUTHENTICATIONFAILED] Invalid credentials',
	created_by: 'admin',
	created_at: '2026-11-29T09:00:00Z',
	updated_at: '2026-11-29T09:00:00Z'
};

describe('the api', () => {
	test('a mailbox keeps the server values, the password stays the mask', async () => {
		const calls = answer({ success: true, data: { mailboxes: [VIEW] } });
		const [m] = await listMailboxes();
		expect(calls[0]).toEqual({ url: '/api/integrations/mail-intake/mailboxes', method: 'GET' });
		expect(m).toMatchObject({
			id: 'mbx_1',
			port: 143,
			security: 'starttls',
			tls_verify: false,
			confirm: false,
			password: '********',
			priority: 'high',
			category: 'network',
			last_error: 'NO [AUTHENTICATIONFAILED] Invalid credentials'
		});
	});

	test('missing values get the server defaults: TLS on 993, INBOX, certificate checked', () => {
		const m = v.parse(MailboxSchema, { id: 'mbx_2', name: 'Help', security: 'what' });
		expect(m).toMatchObject({
			security: 'tls',
			port: 993,
			folder: 'INBOX',
			tls_verify: true,
			priority: 'medium'
		});
	});

	test('a test answers ok and the number of mails, or the mail server words', async () => {
		answer({ success: true, data: { ok: true, messages: 7 } });
		const ok = await testMailbox('mbx_1');
		expect(ok).toEqual({ ok: true, error: '', messages: 7 });
		expect(checkText(ok, 'Support')).toBe('Connected. Mails in Support: 7.');
		answer({ success: true, data: { ok: false, error: 'dial tcp: connection refused', messages: 0 } });
		const bad = await testMailbox('mbx_1');
		expect(checkText(bad, 'INBOX')).toBe('dial tcp: connection refused');
	});

	test('a poll already running answers busy instead of failing', async () => {
		answer({ success: false, error: 'The mailbox is being read right now.', code: 'busy' }, 409);
		const r = await runMailbox('mbx_1');
		expect(r.busy).toBe(true);
		expect(runText(r)).toBe(en.mailintake.run_busy);
		answer({ success: false, error: 'Mailbox not found.' }, 404);
		await expect(runMailbox('mbx_1')).rejects.toBeInstanceOf(ApiError);
	});

	test('the log reads direction, ticket and reason', async () => {
		const calls = answer({
			success: true,
			data: {
				messages: [
					{
						id: 'a',
						direction: 'out',
						ticket_id: 12,
						address: 'erika@example.com',
						outcome: 'sent',
						reason: 'confirm',
						at: 'x'
					},
					{
						id: 'b',
						direction: 'in',
						ticket_id: 0,
						address: 'mailer-daemon@example.com',
						outcome: 'ignored',
						reason: 'bounce',
						at: 'y'
					}
				]
			}
		});
		const log = await mailboxLog('mbx_1', 50);
		expect(calls[0]?.url).toBe('/api/integrations/mail-intake/mailboxes/mbx_1/log?limit=50');
		expect(log.map((m) => [m.direction, m.ticket_id, m.outcome, m.reason])).toEqual([
			['out', 12, 'sent', 'confirm'],
			['in', 0, 'ignored', 'bounce']
		]);
	});

	test('a refused field is named by the code invalid_<field>', () => {
		expect(refusedField(new ApiError('The host is not valid.', 400, { code: 'invalid_host' }))).toBe('host');
		expect(refusedField(new ApiError('Mailbox not found.', 404))).toBe('');
	});
});

describe('the state of a mailbox', () => {
	test('off, not read yet, read, or failed with the error', () => {
		expect(mailboxState({ enabled: false, last_poll_at: 'x', last_error: 'boom' })).toBe('off');
		expect(mailboxState({ enabled: true, last_poll_at: '', last_error: '' })).toBe('new');
		expect(mailboxState({ enabled: true, last_poll_at: 'x', last_error: '' })).toBe('ok');
		expect(mailboxState({ enabled: true, last_poll_at: 'x', last_error: 'boom' })).toBe('error');
	});
});

describe('the port', () => {
	test('follows the security while it is a default or empty', () => {
		expect(portFor('starttls', '993', false)).toBe('143');
		expect(portFor('tls', '143', false)).toBe('993');
		expect(portFor('tls', '', false)).toBe('993');
	});
	test('stays once someone typed one, and is never replaced when it is no default', () => {
		expect(portFor('starttls', '993', true)).toBe('993');
		expect(portFor('starttls', '1993', false)).toBe('1993');
		expect(portFor('starttls', '', true)).toBe('143');
	});
});

describe('what became of a mail', () => {
	test('outcomes in words, a failed mail out is "not sent"', () => {
		expect(outcomeText({ direction: 'in', outcome: 'ticket' })).toBe('Ticket opened');
		expect(outcomeText({ direction: 'in', outcome: 'comment' })).toBe('Comment added');
		expect(outcomeText({ direction: 'in', outcome: 'ignored' })).toBe('Left alone');
		expect(outcomeText({ direction: 'in', outcome: 'failed' })).toBe('Not readable');
		expect(outcomeText({ direction: 'out', outcome: 'sent' })).toBe('Sent');
		expect(outcomeText({ direction: 'out', outcome: 'failed' })).toBe('Not sent');
	});

	test('every reason the server writes has its own words', () => {
		const reasons = [
			'auto_submitted',
			'auto_reply',
			'bulk',
			'bounce',
			'own_mail',
			'rate_limited',
			'no_sender',
			'too_large',
			'duplicate'
		];
		const texts = reasons.map((reason) => reasonText({ direction: 'in', outcome: 'ignored', reason }));
		expect(texts.filter((x, i) => !x || x === reasons[i] || x.startsWith('mailintake.'))).toEqual([]);
		expect(new Set(texts).size).toBe(reasons.length);
		expect(reasonText({ direction: 'in', outcome: 'ignored', reason: 'rate_limited' })).toBe(
			'More than 20 mails from this address in an hour'
		);
		expect(reasonText({ direction: 'in', outcome: 'failed', reason: 'unreadable' })).toBe(
			'The mail could not be read'
		);
		expect(reasonText({ direction: 'in', outcome: 'ticket', reason: '' })).toBe('');
	});

	test('a mail out says which mail it was, and what the mail server said when it failed', () => {
		expect(reasonText({ direction: 'out', outcome: 'sent', reason: 'confirm' })).toBe(
			'Confirmation with the ticket number'
		);
		expect(reasonText({ direction: 'out', outcome: 'sent', reason: 'status' })).toBe('Change of status');
		expect(
			reasonText({
				direction: 'out',
				outcome: 'failed',
				reason: 'comment: 550 5.1.1 mailbox unavailable: no'
			})
		).toBe('Answer from staff. The mail server said: 550 5.1.1 mailbox unavailable: no');
	});
});

describe('what a poll did', () => {
	const result = { started: false, tickets: 0, comments: 0, ignored: 0, failed: 0 };
	test('the first read, nothing new, or the counts', () => {
		expect(runText({ ok: true, error: '', busy: false, result: { ...result, started: true } })).toBe(
			en.mailintake.run_started
		);
		expect(runText({ ok: true, error: '', busy: false, result })).toBe('Read. No new mails.');
		expect(
			runText({
				ok: true,
				error: '',
				busy: false,
				result: { ...result, tickets: 2, comments: 1, ignored: 3 }
			})
		).toBe('Read. New tickets: 2, comments: 1, left alone: 3, not readable: 0.');
	});
	test('a failed poll shows the mail server words', () => {
		expect(runText({ ok: false, error: 'connection reset', busy: false, result })).toBe('connection reset');
		expect(runText({ ok: false, error: '', busy: false, result })).toBe('Reading the mailbox failed.');
	});
});
