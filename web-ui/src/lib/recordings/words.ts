/**
 * The recordings in words, without a DOM: the length as a clock, the kind
 * of session, the state, the modes and scopes of the rules, and the
 * filters of the list as the query the server reads.
 */

import { tf } from '#lib/i18n/i18n.svelte.ts';
import type { ListQuery, Recording } from '#lib/api/recordings.ts';

/** 61500 → "1:01", 3723000 → "1:02:03" */
export function clock(ms: number): string {
	const total = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
	const h = Math.floor(total / 3600);
	const m = Math.floor((total % 3600) / 60);
	const s = total % 60;
	const ss = String(s).padStart(2, '0');
	return h ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

export function kindLabel(kind: string): string {
	switch (kind) {
		case 'screen':
			return tf('recordings.kind_screen', 'Screen');
		case 'rdp':
			return tf('recordings.kind_rdp', 'RDP');
		case 'vnc':
			return tf('recordings.kind_vnc', 'VNC');
		case 'mesh':
			return tf('recordings.kind_mesh', 'MeshAgent');
		case 'terminal':
			return tf('recordings.kind_terminal', 'Terminal');
		case 'client':
			return tf('recordings.kind_client', 'NeoDesk Desktop');
	}
	return kind;
}

export function stateLabel(state: string): string {
	switch (state) {
		case 'recording':
			return tf('recordings.state_recording', 'Recording');
		case 'finished':
			return tf('recordings.state_finished', 'Finished');
		case 'interrupted':
			return tf('recordings.state_interrupted', 'Broken off');
		case 'unrecorded':
			return tf('recordings.state_unrecorded', 'Not recorded: the computer does not allow recording');
	}
	return state;
}

export function modeLabel(mode: string): string {
	switch (mode) {
		case 'off':
			return tf('recordings.mode_off', 'Off');
		case 'on_request':
			return tf('recordings.mode_on_request', 'On request');
		case 'always':
			return tf('recordings.mode_always', 'Always');
		case '':
			return tf('recordings.mode_inherit', 'From the wider rule');
	}
	return mode;
}

/** A rule's watermark: on, off, or '' for the wider rule's */
export function watermarkLabel(watermark: string): string {
	switch (watermark) {
		case 'on':
			return tf('recordings.watermark_on', 'Watermark on');
		case 'off':
			return tf('recordings.watermark_off', 'Watermark off');
		case '':
			return tf('recordings.watermark_inherit', 'Watermark from the wider rule');
	}
	return watermark;
}

export function scopeLabel(scope: string): string {
	switch (scope) {
		case 'server':
			return tf('recordings.scope_server', 'Whole server');
		case 'org':
			return tf('recordings.scope_org', 'Organization');
		case 'group':
			return tf('recordings.scope_group', 'Device group');
		case 'device':
			return tf('recordings.scope_device', 'Device');
	}
	return scope;
}

/** A terminal recording plays as text, everything else as video */
export function isText(r: Pick<Recording, 'format'>): boolean {
	return r.format === 'cast';
}

/** The legal hold filter: every recording, the held ones, the others */
export type HoldFilter = '' | 'held' | 'not_held';

export interface Filters {
	device: string;
	person: string;
	from: string;
	to: string;
	hold?: HoldFilter;
}

/** The filters as the list's query: empty fields are left out */
export function listQuery(f: Filters, page: number, pageSize: number): ListQuery {
	const q: ListQuery = { limit: pageSize, offset: Math.max(0, page - 1) * pageSize };
	if (f.device.trim()) q.device = f.device.trim();
	if (f.person.trim()) q.person = f.person.trim();
	if (/^\d{4}-\d{2}-\d{2}$/.test(f.from)) q.from = f.from;
	if (/^\d{4}-\d{2}-\d{2}$/.test(f.to)) q.to = f.to;
	if (f.hold === 'held') q.held = 'true';
	if (f.hold === 'not_held') q.held = 'false';
	return q;
}

/** "Held since 29.11.2026, 10:00 by anna: Case 2026-17", for the hold's tooltip */
export function holdLine(r: Pick<Recording, 'held' | 'hold_ms' | 'hold_by' | 'hold_reason'>): string {
	if (!r.held) return '';
	return tf('recordings.held_line', 'Held since {when} by {name}: {reason}', {
		when: r.hold_ms ? new Date(r.hold_ms).toLocaleString() : '-',
		name: r.hold_by || '-',
		reason: r.hold_reason
	});
}

/**
 * The recording of a connection session, for the session history: the
 * one that names the session, else the one of the device that started in
 * the session's time.
 */
export function recordingOf(
	session: { id?: number | string | null; host_id?: string; started_at?: string; ended_at?: string | null },
	recordings: readonly Recording[]
): Recording | null {
	const id = Number(session.id);
	const named = recordings.find((r) => r.session_id !== null && r.session_id === id);
	if (named) return named;
	const start = Date.parse(session.started_at ?? '');
	if (!Number.isFinite(start)) return null;
	const end = session.ended_at ? Date.parse(session.ended_at) : Date.now();
	return (
		recordings.find(
			(r) =>
				r.session_id === null &&
				(!session.host_id || r.device_id === session.host_id) &&
				r.started_ms >= start - 60_000 &&
				r.started_ms <= (Number.isFinite(end) ? end : Date.now())
		) ?? null
	);
}

/** "Recording 3f2a… of device 123 watched": the recording's ID in an audit entry */
export function recordingInAudit(action: string, details: string): string {
	if (!action.startsWith('recording_')) return '';
	const m = /\bRecording ([0-9a-f]{16,64})\b/.exec(details);
	return m?.[1] ?? '';
}
