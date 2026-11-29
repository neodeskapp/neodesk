/**
 * The device password sheet: says when the computer's client can't take a
 * password from the console, offers Show only to an account that may and
 * has a second factor, sends the account's password and code with Show,
 * and hides the revealed password again after the time the server names.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { DevicePasswordStatus } from '../../src/lib/api/devicePassword.ts';

const api = vi.hoisted(() => ({
	status: null as unknown,
	reveal: vi.fn()
}));

vi.mock('../../src/lib/api/devicePassword.ts', () => ({
	getDevicePassword: async () => api.status,
	setDevicePassword: async () => api.status,
	removeDevicePassword: async () => api.status,
	revealPassword: api.reveal,
	getPasswordPolicy: async () => null,
	savePasswordPolicy: async () => null
}));

import DevicePasswordSheet from '../../src/lib/devices/dialogs/DevicePasswordSheet.svelte';

function status(over: Partial<DevicePasswordStatus>): DevicePasswordStatus {
	return {
		available: true,
		set: true,
		op: 'set',
		state: 'applied',
		state_reason: '',
		source: 'generated',
		reason: 'manual',
		set_at: '2026-11-29T10:00:00Z',
		set_by: 'boss',
		applied_at: '2026-11-29T10:01:00Z',
		changed_at: '',
		client: 'capable',
		policy: null,
		may_set: true,
		may_use: true,
		may_show: true,
		show_needs: { password: true, code: true },
		...over
	} as DevicePasswordStatus;
}

function open() {
	render(DevicePasswordSheet, { device: { id: '900100020' }, settle: () => {} });
}

beforeEach(() => {
	api.reveal.mockReset();
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
});

// t() answers with the key in the unit tests
describe('device password sheet', () => {
	test('a RustDesk client: says it cannot take a password from the console', async () => {
		api.status = status({ client: 'stock', set: false, op: '', state: '' });
		open();
		expect(await screen.findByText('devices.device_password_client_stock')).toBeTruthy();
		expect(screen.getByText('devices.device_password_state_none')).toBeTruthy();
	});

	test('no Show without the permission, and only a hint without a second factor', async () => {
		api.status = status({ may_show: false });
		open();
		await screen.findByText('devices.device_password_state_applied');
		expect(screen.queryByText('devices.device_password_show_desc')).toBeNull();
		cleanup();
		api.status = status({ show_needs: { password: true, code: false } });
		open();
		expect(await screen.findByText('devices.device_password_show_needs_2fa')).toBeTruthy();
		expect(screen.queryByLabelText('devices.device_password_code')).toBeNull();
	});

	test('Show sends the password and the code, shows the answer and hides it after the given time', async () => {
		api.status = status({});
		api.reveal.mockResolvedValue({ password: 'abcd-efgh-jkmn-pqrs', hideAfter: 30 });
		open();
		const pass = await screen.findByLabelText('devices.device_password_your_password');
		await fireEvent.input(pass, { target: { value: 'my own password' } });
		await fireEvent.input(screen.getByLabelText('devices.device_password_code'), {
			target: { value: ' 123456 ' }
		});
		vi.useFakeTimers();
		await fireEvent.click(screen.getByRole('button', { name: 'devices.device_password_show' }));
		await vi.waitFor(() => expect(screen.getByText('abcd-efgh-jkmn-pqrs')).toBeTruthy());
		expect(api.reveal).toHaveBeenCalledWith('900100020', { password: 'my own password', code: '123456' });
		await vi.advanceTimersByTimeAsync(29_000);
		expect(screen.queryByText('abcd-efgh-jkmn-pqrs')).toBeTruthy();
		await vi.advanceTimersByTimeAsync(2_000);
		expect(screen.queryByText('abcd-efgh-jkmn-pqrs')).toBeNull();
	});
});
