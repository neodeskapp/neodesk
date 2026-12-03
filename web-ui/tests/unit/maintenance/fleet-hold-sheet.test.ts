/**
 * The task sheet offers "Hold alerts" for a repeating task and when a task
 * is changed, and sends what the task keeps, because the API server holds
 * the devices of every run of it (#618).
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import TaskSheet from '../../../src/routes/(console)/fleet/TaskSheet.svelte';
import type { Task } from '../../../src/lib/api/fleet.ts';

let sent: { method: string; url: string; body: Record<string, unknown> }[];

beforeEach(() => {
	sent = [];
	vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
		const url = new URL(input, location.origin);
		sent.push({
			method: init?.method ?? 'GET',
			url: url.pathname,
			body: JSON.parse(String(init?.body ?? '{}'))
		});
		const data = { success: true, id: 5 };
		return {
			ok: true,
			status: 200,
			redirected: false,
			url: url.href,
			headers: new Headers({ 'content-type': 'application/json' }),
			json: async () => data,
			text: async () => JSON.stringify(data)
		} as unknown as Response;
	});
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

const nightly = {
	id: '5',
	name: 'Nightly restart',
	type: 'restart',
	targets: 'D1, D2',
	schedule_type: 'cron',
	schedule_value: '0 3 * * *',
	script: '',
	retries: 0,
	timeout: 300,
	hold_alerts: true
} as unknown as Task;

const hold = () => screen.getByRole('checkbox', { name: /maintenance\.fleet_hold/ }) as HTMLInputElement;

test('a repeating task that holds alerts shows it ticked and keeps it on save', async () => {
	render(TaskSheet, { task: nightly, unavailable: false, onclose: () => {}, onsaved: () => {} });
	expect(hold().checked).toBe(true);
	await fireEvent.click(screen.getByRole('button', { name: 'fleet.save' }));
	await vi.waitFor(() => expect(sent.some((r) => r.method === 'PUT')).toBe(true));
	const put = sent.find((r) => r.method === 'PUT')!;
	expect(put.url).toBe('/api/panel/fleet/tasks/5');
	expect(put.body.hold_alerts).toBe(true);
});

test('unticking it on a changed task sends it off', async () => {
	render(TaskSheet, { task: nightly, unavailable: false, onclose: () => {}, onsaved: () => {} });
	await fireEvent.click(hold());
	await fireEvent.click(screen.getByRole('button', { name: 'fleet.save' }));
	await vi.waitFor(() => expect(sent.some((r) => r.method === 'PUT')).toBe(true));
	expect(sent.find((r) => r.method === 'PUT')!.body.hold_alerts).toBe(false);
});
