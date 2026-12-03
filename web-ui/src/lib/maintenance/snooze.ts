/**
 * Pausing an alert rule, or muting it for one device, until a time: the
 * choices the pause menus offer and the end each one means, and which
 * rules have been off so long that the Automation page points at them.
 * The server takes the end as ends_at (routes/automation/snooze.go).
 */

import { dayKey, dayStart, shiftDay, wallClockInstant } from '#lib/i18n/format.ts';

export type SnoozeChoice = '1h' | '4h' | 'tomorrow' | 'custom';

/** The choices in the order the menus list them */
export const SNOOZE_CHOICES: readonly SnoozeChoice[] = ['1h', '4h', 'tomorrow', 'custom'];

/**
 * The end a choice means, from now in the reader's zone (account, else
 * browser): one hour, four hours, or 08:00 tomorrow. custom takes the date
 * picked (a datetime-local value); null when it is empty, not a date or not
 * in the future.
 */
export function snoozeUntil(choice: SnoozeChoice, now: Date, custom = ''): number | null {
	switch (choice) {
		case '1h':
			return now.getTime() + 3600_000;
		case '4h':
			return now.getTime() + 4 * 3600_000;
		case 'tomorrow': {
			const at = dayStart(shiftDay(dayKey(now), 1), { hour: 8 });
			return at ? at.getTime() : null;
		}
		case 'custom': {
			if (!custom) return null;
			const at = wallClockInstant(custom);
			return at !== null && at > now.getTime() ? at : null;
		}
	}
}

/** Thirty days, the time after which a rule that is off gets a hint */
export const LONG_OFF_MS = 30 * 24 * 3600_000;

/** What longOff reads of a rule */
export interface RuleState {
	enabled: boolean;
	/** The rule's last change, as the server wrote it */
	updated_at?: string | null;
	/** Set while the rule is paused: it is not off for good */
	pause_ends_at?: number | null;
}

/** The server's time text as a moment; SQLite writes "2026-11-30 10:00:00" in UTC */
function moment(text: string): number {
	const iso = /^\d{4}-\d\d-\d\d \d\d:\d\d(:\d\d)?$/.test(text) ? text.replace(' ', 'T') + 'Z' : text;
	return new Date(iso).getTime();
}

/** Whether a rule has been turned off, not paused, for more than 30 days */
export function longOff(rule: RuleState, now: Date): boolean {
	if (rule.enabled || rule.pause_ends_at || !rule.updated_at) return false;
	const at = moment(rule.updated_at);
	return Number.isFinite(at) && now.getTime() - at > LONG_OFF_MS;
}
