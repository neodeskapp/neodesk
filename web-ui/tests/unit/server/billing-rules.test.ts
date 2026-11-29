/**
 * Billing rules: the bounds the settings and the package sheet check, a
 * package's own rules to and from its form, and that a change to a rule
 * in Billing settings is saved to the rules and not to the mail options.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import BillingSettings from '../../../src/routes/(console)/billing/BillingSettings.svelte';
import {
	packageRuleForm,
	packageRulesBody,
	ruleErrors,
	ruleFormat,
	wholeNumber
} from '../../../src/routes/(console)/billing/rules.ts';

describe('rule values', () => {
	test('numbers out of bounds and a cap below the minimum are refused', () => {
		expect(ruleErrors({ idle_threshold_minutes: 0 })).toHaveProperty('idle_threshold_minutes');
		expect(ruleErrors({ free_seconds: 3601 })).toHaveProperty('free_seconds');
		expect(ruleErrors({ cap_minutes: Number.NaN })).toHaveProperty('cap_minutes');
		expect(ruleErrors({ minimum_minutes: 30, cap_minutes: 20 })).toHaveProperty('cap_minutes');
		expect(ruleErrors({ minimum_minutes: 30, cap_minutes: 0 })).toEqual({});
		expect(ruleErrors({ idle_threshold_minutes: 2, free_seconds: 60, cap_minutes: 240 })).toEqual({});
	});

	test('a number field reads empty as 0 and anything else that is no whole number as NaN', () => {
		expect(wholeNumber('')).toBe(0);
		expect(wholeNumber('15')).toBe(15);
		expect(wholeNumber(15)).toBe(15);
		expect(wholeNumber('1.5')).toBeNaN();
		expect(wholeNumber('-3')).toBeNaN();
	});

	test('values in words', () => {
		expect(ruleFormat('cap_minutes', 0)).toBe('off');
		expect(ruleFormat('cap_minutes', 240)).toBe('240 min');
		expect(ruleFormat('idle_bill_threshold', false)).toBe('the whole stretch');
	});
});

describe("a package's own rules", () => {
	test('rules a package leaves out follow the server, the others round-trip', () => {
		const form = packageRuleForm({ idle_exclude: true, minimum_minutes: 15, idle_bill_threshold: true });
		expect(form.idle_exclude).toBe('on');
		expect(form.minimum_minutes).toBe('15');
		expect(form.idle_bill_threshold).toBe('past');
		expect(form.cap_minutes).toBe('server');
		expect(packageRulesBody(form)).toEqual({
			idle_exclude: true,
			minimum_minutes: 15,
			idle_bill_threshold: true
		});
	});

	test('a package that sets nothing sends null', () => {
		expect(packageRulesBody(packageRuleForm(null))).toBeNull();
	});

	test('off is a value of its own, not the server rule', () => {
		const form = packageRuleForm(null);
		form.require_work_report = 'off';
		expect(packageRulesBody(form)).toEqual({ require_work_report: false });
	});
});

describe('billing settings saves the rules', () => {
	let calls: { method: string; path: string; body: unknown }[] = [];

	beforeEach(() => {
		calls = [];
		Element.prototype.scrollIntoView = () => {};
		vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
			const path = new URL(input, location.origin).pathname;
			const method = init?.method ?? 'GET';
			const body = init?.body ? JSON.parse(String(init.body)) : undefined;
			calls.push({ method, path, body });
			const answer = path.endsWith('/billing/rules')
				? { rules: body ?? { idle_exclude: false, idle_threshold_minutes: 2, default_rounding_minutes: 10 } }
				: path.endsWith('/email-config')
					? { config: { help_requests_enabled: true } }
					: { configured: true };
			return new Response(JSON.stringify(answer), {
				status: 200,
				headers: { 'Content-Type': 'application/json' }
			});
		});
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
	});

	test('turning idle time on PUTs the rules with it and leaves the mail options alone', async () => {
		render(BillingSettings, { open: true, canManage: true });
		const idle = await screen.findByRole('checkbox', { name: 'Leave out idle time' });
		expect(idle).not.toBeChecked();
		await fireEvent.click(idle);
		await fireEvent.click(
			await screen.findByRole('button', { name: 'commercialization.notifications.save' })
		);
		await vi.waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
		const puts = calls.filter((c) => c.method === 'PUT');
		expect(puts.map((c) => c.path)).toEqual(['/api/panel/billing/rules']);
		expect(puts[0]?.body).toMatchObject({ idle_exclude: true, idle_threshold_minutes: 2 });
	});
});
