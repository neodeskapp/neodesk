/**
 * The NeoPBX link (docs/neopbx.md) with the real English strings: the
 * sheet's checks and body, the settings section's test, and the incoming
 * call notice with the caller's computers.
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import en from '../../../../neodesk-server/console/static/files/lang/en.json';
import type { NeoPBXIncomingCall, NeoPBXLink } from '../../../src/lib/api/neopbx.ts';
import { failureKey } from '../../../src/lib/api/neopbx.ts';
import { setStrings } from '../../../src/lib/i18n/i18n.svelte.ts';
import NeoPBXSection from '../../../src/lib/integrations/neopbx/NeoPBXSection.svelte';
import NeoPBXSheet from '../../../src/lib/integrations/neopbx/NeoPBXSheet.svelte';
import { hostOf, linkBody, linkProblems } from '../../../src/lib/integrations/neopbx/link.ts';
import IncomingCalls from '../../../src/lib/neopbx/IncomingCalls.svelte';
import { callerName, visibleCalls } from '../../../src/lib/neopbx/incoming.ts';

type Strings = Parameters<typeof setStrings>[2];

beforeEach(() => {
	setStrings('en', 'ltr', en as unknown as Strings);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

const json = (data: unknown, status = 200) =>
	new Response(JSON.stringify(status < 300 ? { success: true, data } : data), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});

const stored: NeoPBXLink = {
	enabled: true,
	url: 'https://pbx.fernhill.example',
	token_set: true,
	extensions: {},
	match_email: false
};

describe('the sheet', () => {
	test('a stored token stays for the same host and is needed again for another', () => {
		expect(
			linkProblems(
				{ url: 'https://pbx.fernhill.example/', token: '', enabled: true, matchEmail: false },
				stored
			)
		).toEqual({});
		expect(
			linkProblems(
				{ url: 'https://pbx2.fernhill.example', token: '', enabled: true, matchEmail: false },
				stored
			)
		).toEqual({
			token: 'token'
		});
		expect(
			linkProblems(
				{ url: 'https://pbx2.fernhill.example', token: '', enabled: false, matchEmail: false },
				stored
			)
		).toEqual({});
	});

	test('an address must be http or https, and on needs one', () => {
		expect(linkProblems({ url: 'ftp://pbx', token: 'x', enabled: false, matchEmail: false }, stored)).toEqual(
			{
				url: 'address'
			}
		);
		expect(linkProblems({ url: '', token: 'x', enabled: true, matchEmail: false }, stored)).toEqual({
			url: 'address'
		});
		expect(hostOf('https://PBX.example:8443/x')).toBe('pbx.example:8443');
	});

	test('the body carries the token only when one was typed', () => {
		expect(
			linkBody({ url: ' https://pbx.fernhill.example ', token: '', enabled: true, matchEmail: false })
		).toEqual({
			url: 'https://pbx.fernhill.example',
			enabled: true,
			match_email: false
		});
		expect(
			linkBody({ url: 'https://pbx.fernhill.example', token: ' npt_x ', enabled: false, matchEmail: false })
				.token
		).toBe('npt_x');
	});

	test('matching by e-mail address is off until the box is ticked, and a save sends it', async () => {
		const fetch = vi.fn(async (_input: string, init: RequestInit = {}) =>
			json({ ...stored, ...JSON.parse(String(init.body ?? '{}')) })
		);
		vi.stubGlobal('fetch', fetch);
		const onsaved = vi.fn();
		render(NeoPBXSheet, { link: stored, onclose: () => {}, onsaved });
		const box = screen.getByRole('checkbox', { name: 'Find extensions by e-mail address' });
		expect(box).not.toBeChecked();
		expect(screen.getByText(en.neopbx.match_email_hint)).toBeInTheDocument();
		await fireEvent.click(box);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(onsaved).toHaveBeenCalled());
		const put = fetch.mock.calls.find(([, i]) => i?.method === 'PUT');
		expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({ match_email: true });
	});

	test('every failure code has its words, an unknown one the unreachable ones', () => {
		expect(failureKey('sign_in')).toBe('neopbx.failure.sign_in');
		expect(failureKey('nonsense')).toBe('neopbx.failure.unreachable');
	});
});

describe('the settings section', () => {
	test('shows the link without the token and says what the test found', async () => {
		const fetch = vi.fn(async (input: string, init: RequestInit = {}) => {
			if (init.method === 'POST') return json({ ok: false, error: 'sign_in', duration_ms: 12 });
			return json(stored);
		});
		vi.stubGlobal('fetch', fetch);
		render(NeoPBXSection);
		expect(await screen.findByText('https://pbx.fernhill.example')).toBeInTheDocument();
		expect(screen.getByText('Stored')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Test' }));
		expect(await screen.findByText('NeoPBX did not accept the API token.')).toBeInTheDocument();
		expect(
			fetch.mock.calls.some(
				([u, i]) => String(u).endsWith('/api/integrations/neopbx/test') && i?.method === 'POST'
			)
		).toBe(true);
	});
});

const ringing: NeoPBXIncomingCall = {
	call_id: 'c-9',
	number: '+493023125700',
	name: '',
	started_at: '2026-12-06T10:00:00.000Z',
	people: [
		{
			id: '101',
			kind: 'person',
			name: 'Nora Vogel',
			company: '',
			email: 'nora.vogel@vogel-bau.example',
			phone: '+49 30 23125700',
			open_url: 'https://desk.fernhill.example/users/101',
			devices: [
				{
					id: '481516234',
					name: 'VOGEL-LAPTOP',
					online: true,
					connect_url: 'https://desk.fernhill.example/remote/481516234'
				}
			]
		}
	]
};

describe('the incoming call notice', () => {
	test('names the caller by the first person, else NeoPBX, else the number', () => {
		expect(callerName(ringing)).toBe('Nora Vogel');
		expect(callerName({ ...ringing, people: [], name: 'Hartmann' })).toBe('Hartmann');
		expect(callerName({ ...ringing, people: [] })).toBe('+493023125700');
		expect(visibleCalls([ringing, { ...ringing, call_id: 'c-10' }], ['c-9']).map((c) => c.call_id)).toEqual([
			'c-10'
		]);
	});

	test('shows a call at the extension with Connect for each computer, and hides it on request', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async (input: string) =>
				String(input).endsWith('/me')
					? json({ enabled: true, extension: '200', error: '' })
					: json({ items: [ringing], total: 1 })
			)
		);
		render(IncomingCalls, { every: 60_000 });
		const connect = await screen.findByRole('link', { name: 'Connect to VOGEL-LAPTOP' });
		expect(connect).toHaveAttribute('href', 'https://desk.fernhill.example/remote/481516234');
		expect(screen.getByText('Call from Nora Vogel')).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Hide this call' }));
		await waitFor(() => expect(screen.queryByText('Call from Nora Vogel')).toBeNull());
	});

	test('asks for nothing more while the link is off for the person', async () => {
		const fetch = vi.fn(async () => json({ enabled: false, extension: '', error: '' }));
		vi.stubGlobal('fetch', fetch);
		render(IncomingCalls, { every: 10 });
		await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
		await new Promise((r) => setTimeout(r, 50));
		expect(fetch).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('region')).toBeNull();
	});
});
