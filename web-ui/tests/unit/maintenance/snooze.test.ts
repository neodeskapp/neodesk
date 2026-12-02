import { describe, expect, test } from 'vitest';
import { longOff, snoozeUntil } from '../../../src/lib/maintenance/snooze.ts';

describe('pause a rule until a time', () => {
	const now = new Date(2026, 10, 30, 22, 15, 0);
	test('one hour, four hours and tomorrow 08:00', () => {
		expect(snoozeUntil('1h', now)).toBe(now.getTime() + 3600_000);
		expect(snoozeUntil('4h', now)).toBe(now.getTime() + 4 * 3600_000);
		expect(new Date(snoozeUntil('tomorrow', now)!)).toEqual(new Date(2026, 11, 1, 8, 0, 0));
	});
	test('a date picked has to be in the future', () => {
		expect(snoozeUntil('custom', now, '2026-12-24T09:00')).toBe(new Date(2026, 11, 24, 9, 0).getTime());
		expect(snoozeUntil('custom', now, '2026-11-01T09:00')).toBeNull();
		expect(snoozeUntil('custom', now, '')).toBeNull();
	});
});

describe('rules off for more than 30 days', () => {
	const now = new Date('2026-11-30T12:00:00Z');
	test('a rule off since October gets the hint, one off since last week not', () => {
		expect(longOff({ enabled: false, updated_at: '2026-10-20T08:00:00.000Z' }, now)).toBe(true);
		expect(longOff({ enabled: false, updated_at: '2026-11-25T08:00:00.000Z' }, now)).toBe(false);
	});
	test('a rule that is on, or only paused, gets none', () => {
		expect(longOff({ enabled: true, updated_at: '2026-01-01T08:00:00.000Z' }, now)).toBe(false);
		expect(longOff({ enabled: false, updated_at: '2026-01-01T08:00:00.000Z', pause_ends_at: 1 }, now)).toBe(
			false
		);
	});
});
