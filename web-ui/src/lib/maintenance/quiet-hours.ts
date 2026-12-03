/**
 * An alert rule's quiet hours in the rule sheet: the form's values from
 * what the server sent and the PUT body from the form
 * (routes/automation/quiet.go), and the short "Quiet Mon–Fri 22:00–07:00"
 * the rules list shows.
 */

import { formatTime } from '#lib/i18n/format.ts';
import type { QuietHours, QuietHoursBody } from '#lib/api/automation.ts';

export const WEEKDAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;
export type Weekday = (typeof WEEKDAYS)[number];

/** The lowest severity sent at once all the same: critical, warning and above, or none */
export const BYPASS_CHOICES = ['critical', 'warning', ''] as const;
/** info (every alert at once) only comes from the API; the sheet keeps it but doesn't offer it */
export type Bypass = (typeof BYPASS_CHOICES)[number] | 'info';

export interface QuietForm {
	on: boolean;
	days: Weekday[];
	/** HH:MM; an end at or before the start is on the next day */
	start: string;
	end: string;
	/** '' for the server's time zone */
	zone: string;
	summary: 'send' | 'drop';
	bypass: Bypass;
}

const isWeekday = (d: string): d is Weekday => (WEEKDAYS as readonly string[]).includes(d);
const isBypass = (s: string): s is Bypass =>
	s === 'info' || (BYPASS_CHOICES as readonly string[]).includes(s);

/** The form for a rule's quiet hours; a rule without any gets them off, weeknights 22:00 to 07:00 */
export function quietForm(qh: QuietHours | null | undefined): QuietForm {
	if (!qh)
		return {
			on: false,
			days: ['mon', 'tue', 'wed', 'thu', 'fri'],
			start: '22:00',
			end: '07:00',
			zone: '',
			summary: 'send',
			bypass: 'critical'
		};
	return {
		on: true,
		days: WEEKDAYS.filter((d) => qh.days.includes(d)),
		start: qh.start_time,
		end: qh.end_time,
		zone: qh.time_zone,
		summary: qh.summary === 'drop' ? 'drop' : 'send',
		// info is above nothing: every alert goes out at once, as with no quiet hours
		bypass: isBypass(qh.bypass_severity) ? qh.bypass_severity : ''
	};
}

const CLOCK = /^([01]?\d|2[0-3]):([0-5]\d)$/;

/** HH:MM with two-digit hours, or null when it is no time of day */
export function clock(text: string): string | null {
	const m = CLOCK.exec(text.trim());
	return m ? `${(m[1] ?? '').padStart(2, '0')}:${m[2] ?? ''}` : null;
}

export type QuietCheck =
	{ ok: true; body: QuietHoursBody } | { ok: false; field: 'days' | 'start' | 'end' | 'same' };

/** The PUT body from the form, or the field that is wrong */
export function quietBody(f: QuietForm): QuietCheck {
	const days = WEEKDAYS.filter((d) => f.days.includes(d));
	if (!days.length) return { ok: false, field: 'days' };
	const start = clock(f.start);
	if (!start) return { ok: false, field: 'start' };
	const end = clock(f.end);
	if (!end) return { ok: false, field: 'end' };
	if (start === end) return { ok: false, field: 'same' };
	return {
		ok: true,
		body: {
			days,
			start_time: start,
			end_time: end,
			time_zone: f.zone.trim(),
			summary: f.summary,
			bypass_severity: f.bypass
		}
	};
}

/** Whether two bodies say the same, so an unchanged section is not saved again */
export function sameQuiet(a: QuietHoursBody | null, b: QuietHoursBody | null): boolean {
	return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * The days as the list says them: runs of three or more as a range
 * ("Mon–Fri"), the rest one by one ("Sat, Sun"). dayName gives a day's
 * short name.
 */
export function dayRanges(days: readonly string[], dayName: (d: Weekday) => string): string {
	const runs: Weekday[][] = [];
	let run: Weekday[] = [];
	for (const d of WEEKDAYS) {
		if (days.includes(d)) run.push(d);
		else if (run.length) {
			runs.push(run);
			run = [];
		}
	}
	if (run.length) runs.push(run);
	const parts: string[] = [];
	for (const r of runs) {
		const first = r[0];
		const last = r[r.length - 1];
		if (r.length >= 3 && first && last) parts.push(`${dayName(first)}–${dayName(last)}`);
		else parts.push(...r.map(dayName));
	}
	return parts.join(', ');
}

type Translate = (key: string, values?: Record<string, string | number>) => string;

/** "Quiet Mon–Fri 22:00–07:00" ("10:00 PM–7:00 AM" on a 12-hour clock), or "Quiet every day 22:00–07:00" */
export function quietSummary(qh: Pick<QuietHours, 'days' | 'start_time' | 'end_time'>, t: Translate): string {
	const days = qh.days.filter(isWeekday);
	const dayText =
		days.length === 7 ? t('maintenance.rule_quiet_every_day') : dayRanges(days, (d) => t(`days.${d}`));
	// Stored HH:MM wall clocks, shown on the reader's clock
	return t('maintenance.rule_quiet_summary', {
		days: dayText,
		from: formatTime(qh.start_time, { empty: qh.start_time }),
		to: formatTime(qh.end_time, { empty: qh.end_time })
	});
}
