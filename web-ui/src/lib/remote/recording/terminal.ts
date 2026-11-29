/**
 * A terminal session recorded as text with timing: asciicast version 2
 * (https://docs.asciinema.org/manual/asciicast/v2/), one JSON header line
 * and then one line per event, [seconds, "o" | "i" | "r", text]. "o" is
 * what the terminal showed, "i" what the person typed, "r" a new size
 * ("120x40"). The lines go up to the server in pieces about once a second.
 */

import type { SessionTap } from './tap.ts';
import type { RecordingUpload } from './upload.ts';

/** How long lines wait before they go up */
const FLUSH_MS = 1000;
/** How many bytes of lines go up at once at most */
const FLUSH_BYTES = 64 << 10;

export interface TerminalRecorderOptions {
	cols?: number;
	rows?: number;
	title?: string;
	/** Clock in milliseconds (tests) */
	now?: () => number;
	/** Timer (tests) */
	schedule?: (fn: () => void, ms: number) => unknown;
	cancel?: (handle: unknown) => void;
}

export class TerminalRecorder implements SessionTap {
	private readonly upload: Pick<RecordingUpload, 'push' | 'finish'>;
	private readonly opts: TerminalRecorderOptions;
	private readonly started: number;
	private readonly out = new TextDecoder('utf-8');
	private readonly inp = new TextDecoder('utf-8');
	private headerDone = false;
	private cols: number;
	private rows: number;
	private lines: string[] = [];
	private bytes = 0;
	private timer: unknown = null;
	private ended = false;
	private lastMs = 0;

	constructor(upload: Pick<RecordingUpload, 'push' | 'finish'>, opts: TerminalRecorderOptions = {}) {
		this.upload = upload;
		this.opts = opts;
		this.started = this.now();
		this.cols = opts.cols ?? 80;
		this.rows = opts.rows ?? 24;
	}

	private now(): number {
		return this.opts.now ? this.opts.now() : Date.now();
	}

	private header(): void {
		if (this.headerDone) return;
		this.headerDone = true;
		const head: Record<string, unknown> = {
			version: 2,
			width: this.cols,
			height: this.rows,
			timestamp: Math.floor(this.started / 1000),
			env: { TERM: 'xterm-256color' }
		};
		if (this.opts.title) head.title = this.opts.title;
		this.add(JSON.stringify(head));
	}

	private add(line: string): void {
		const text = line + '\n';
		this.lines.push(text);
		this.bytes += text.length;
		if (this.bytes >= FLUSH_BYTES) this.flush();
		else if (this.timer === null) {
			const schedule = this.opts.schedule ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
			this.timer = schedule(() => {
				this.timer = null;
				this.flush();
			}, FLUSH_MS);
		}
	}

	private event(code: 'o' | 'i' | 'r', text: string): void {
		if (this.ended || !text) return;
		this.header();
		const ms = this.now() - this.started;
		this.lastMs = Math.max(this.lastMs, ms);
		this.add(JSON.stringify([Math.round(ms) / 1000, code, text]));
	}

	private flush(): void {
		if (this.timer !== null) {
			const cancel = this.opts.cancel ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));
			cancel(this.timer);
			this.timer = null;
		}
		if (!this.lines.length) return;
		const text = this.lines.join('');
		this.lines = [];
		this.bytes = 0;
		this.upload.push(new TextEncoder().encode(text), this.lastMs);
	}

	output(bytes: Uint8Array): void {
		this.event('o', this.out.decode(bytes, { stream: true }));
	}

	input(bytes: Uint8Array): void {
		this.event('i', this.inp.decode(bytes, { stream: true }));
	}

	resize(cols: number, rows: number): void {
		if (!(cols > 0 && rows > 0)) return;
		if (!this.headerDone) {
			this.cols = Math.round(cols);
			this.rows = Math.round(rows);
			return;
		}
		this.event('r', `${Math.round(cols)}x${Math.round(rows)}`);
	}

	end(reason: string): void {
		if (this.ended) return;
		this.header();
		this.ended = true;
		this.flush();
		void this.upload.finish(reason || 'closed', this.lastMs);
	}
}

/** One event of a recording, as the player reads it */
export interface CastEvent {
	t: number;
	code: string;
	data: string;
}

export interface Cast {
	width: number;
	height: number;
	timestamp: number;
	events: CastEvent[];
	/** Seconds from the start to the last event */
	duration: number;
}

/** Reads an asciicast v2 file; lines it can't read are left out */
export function parseCast(text: string): Cast {
	const lines = text.split('\n');
	let width = 80;
	let height = 24;
	let timestamp = 0;
	const events: CastEvent[] = [];
	for (const [i, line] of lines.entries()) {
		if (!line.trim()) continue;
		let value: unknown;
		try {
			value = JSON.parse(line);
		} catch {
			continue;
		}
		if (i === 0 && value && typeof value === 'object' && !Array.isArray(value)) {
			const h = value as Record<string, unknown>;
			if (typeof h.width === 'number') width = h.width;
			if (typeof h.height === 'number') height = h.height;
			if (typeof h.timestamp === 'number') timestamp = h.timestamp;
			continue;
		}
		if (
			Array.isArray(value) &&
			typeof value[0] === 'number' &&
			typeof value[1] === 'string' &&
			typeof value[2] === 'string'
		)
			events.push({ t: value[0], code: value[1], data: value[2] });
	}
	return { width, height, timestamp, events, duration: events.at(-1)?.t ?? 0 };
}
