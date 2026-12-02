/**
 * Export personal data and Erase account: the dialog asks for the admin's
 * own password, makes the admin choose what becomes of the recordings
 * (there is no default), and lists the recordings under legal hold that
 * stop the erasure, from the check and from a refused erasure.
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { ApiError } from '../../../src/lib/api/client.ts';
import type { PersonalDataCheck } from '../../../src/lib/api/personalData.ts';

const api = vi.hoisted(() => ({
	check: null as unknown,
	erase: vi.fn(),
	exportData: vi.fn()
}));

vi.mock('../../../src/lib/api/passkeys.ts', () => ({
	passkeysSupported: () => false,
	confirmWithPasskey: vi.fn(),
	PasskeyCancelled: class PasskeyCancelled extends Error {}
}));

vi.mock('../../../src/lib/api/personalData.ts', async (real) => ({
	...(await real<typeof import('../../../src/lib/api/personalData.ts')>()),
	checkPersonalData: async () => api.check,
	eraseAccount: api.erase,
	exportPersonalData: api.exportData
}));

import PersonalDataDialog from '../../../src/routes/(console)/users/PersonalDataDialog.svelte';

function check(over: Partial<PersonalDataCheck> = {}): PersonalDataCheck {
	return {
		id: 5,
		username: 'olga',
		needs: { password: true, code: false, passkey: false, app: true },
		export: { allowed: true, code: '', error: '' },
		erase: { allowed: true, code: '', error: '' },
		provider: '',
		counts: {
			audit_entries: 4,
			tickets: 2,
			ticket_comments: 1,
			chat_messages: 3,
			direct_conversations: 1,
			sessions: 2,
			connection_sessions: 0,
			api_tokens: 1,
			passkeys: 0,
			client_sign_ins: 0,
			other_records: 0,
			recordings: 2
		},
		held: [],
		...over
	} as PersonalDataCheck;
}

const held = {
	id: 'aa11aa11',
	device_id: '900100001',
	device_name: 'Front desk',
	started_at: 1700000000000,
	reason: 'Case 42',
	by: 'boss'
};

function open(mode: 'export' | 'erase', onerased = vi.fn()) {
	render(PersonalDataDialog, { user: { id: 5, username: 'olga' }, mode, onclose: () => {}, onerased });
	return onerased;
}

async function typePassword() {
	const input = (await screen.findByLabelText(/password/i)) as HTMLInputElement;
	await fireEvent.input(input, { target: { value: 'pw' } });
}

function submit() {
	const button = document.querySelector<HTMLButtonElement>('button[type="submit"]');
	if (!button) throw new Error('no submit button');
	return fireEvent.click(button);
}

function radio(value: string): HTMLInputElement {
	const input = document.querySelector<HTMLInputElement>(`input[type="radio"][value="${value}"]`);
	if (!input) throw new Error(`no ${value} choice`);
	return input;
}

describe('Erase account', () => {
	beforeEach(() => {
		api.check = check();
		api.erase.mockReset();
		api.erase.mockResolvedValue({});
		api.exportData.mockReset();
	});
	afterEach(cleanup);

	test('asks what becomes of the recordings before it erases, and sends the choice', async () => {
		const onerased = open('erase');
		await typePassword();
		await submit();
		expect(await screen.findByText('personal_data.recordings_choice_required')).toBeTruthy();
		expect(api.erase).not.toHaveBeenCalled();
		await fireEvent.click(radio('keep'));
		await submit();
		await waitFor(() => expect(api.erase).toHaveBeenCalledTimes(1));
		expect(api.erase).toHaveBeenCalledWith(5, { password: 'pw', code: undefined, recordings: 'keep' });
		await waitFor(() => expect(onerased).toHaveBeenCalled());
	});

	test('without recordings there is nothing to choose', async () => {
		api.check = check({ counts: { ...check().counts, recordings: 0 } });
		open('erase');
		await typePassword();
		expect(document.querySelector('input[type="radio"]')).toBeNull();
		await submit();
		await waitFor(() => expect(api.erase).toHaveBeenCalledTimes(1));
	});

	test('lists the recordings under legal hold and offers no Erase', async () => {
		api.check = check({ held: [held], erase: { allowed: false, code: 'personal_data_held', error: 'held' } });
		open('erase');
		expect(await screen.findByText('Front desk')).toBeTruthy();
		expect(screen.getByText('personal_data.held_intro')).toBeTruthy();
		expect(document.querySelector('button[type="submit"]')).toBeNull();
	});

	test('a hold the erasure meets shows the same list', async () => {
		api.erase.mockRejectedValue(
			new ApiError('held', 409, {
				code: 'personal_data_held',
				data: { success: false, held: [{ ...held, started_at: '2023-11-14T22:13:20.000Z' }] }
			})
		);
		open('erase');
		await typePassword();
		await fireEvent.click(radio('delete'));
		await submit();
		expect(await screen.findByText('Front desk')).toBeTruthy();
		expect(document.querySelector('button[type="submit"]')).toBeNull();
	});

	test('says why it may not erase', async () => {
		api.check = check({
			erase: { allowed: false, code: 'personal_data_self', error: 'You cannot erase your own account.' }
		});
		open('erase');
		expect(await screen.findByText('You cannot erase your own account.')).toBeTruthy();
		expect(document.querySelector('button[type="submit"]')).toBeNull();
	});
});

describe('Export personal data', () => {
	beforeEach(() => {
		api.check = check();
		api.exportData.mockReset();
		api.exportData.mockResolvedValue({ blob: new Blob(['zip']), filename: 'neodesk-personal-data-5.zip' });
		URL.createObjectURL = vi.fn(() => 'blob:x');
		URL.revokeObjectURL = vi.fn();
	});
	afterEach(cleanup);

	test('sends the password and offers no recordings choice', async () => {
		open('export');
		await typePassword();
		expect(document.querySelector('input[type="radio"]')).toBeNull();
		await submit();
		await waitFor(() => expect(api.exportData).toHaveBeenCalledWith(5, { password: 'pw', code: undefined }));
	});
});
