/**
 * The seam between a remote session and its recording on the server.
 *
 * A session calls sessionTap once when it opens and hands every byte that
 * enters and leaves it to the tap it gets back. A terminal session gives
 * its text, a screen session gives nothing but resize and end (its picture
 * is recorded from the canvas). sessionTap answers null when nothing
 * records the session, so the caller skips the tap altogether.
 *
 * requireRecording runs before a session opens. It resolves when the
 * session may start: nothing has to record it, or the recording has
 * started. It rejects with a RecordingUnavailable when the policy says the
 * session is always recorded and the recording can't start; the session
 * then doesn't open and shows the error's message.
 *
 * What records is set by the recording module with setRecordingProvider.
 * Without one, nothing records and every session may start.
 */

/** The kinds of session the viewer opens */
export type SessionKind = 'terminal' | 'screen' | 'rdp' | 'vnc' | 'mesh';

/** One session as the tap knows it */
export interface TapSession {
	kind: SessionKind;
	/** The device's NeoDesk ID (or the remote target's ID for RDP and VNC) */
	deviceId: string;
	/** The connection session's ID on the server, '' when it has none yet */
	sessionId: string;
}

/** Where a session's bytes go while it is recorded */
export interface SessionTap {
	/** Bytes the remote side sent and the session shows */
	output(bytes: Uint8Array): void;
	/** Bytes the person in the viewer typed and the session sent */
	input(bytes: Uint8Array): void;
	/** The terminal's new size in columns and rows, or the screen's in pixels */
	resize(cols: number, rows: number): void;
	/** The session ended; the recording is finished and uploaded */
	end(reason: string): void;
}

/** What the recording module plugs in */
export interface RecordingProvider {
	tap(session: TapSession): SessionTap | null;
	require(session: TapSession): Promise<void>;
}

/** The session must be recorded and the recording can't start */
export class RecordingUnavailable extends Error {
	/** A machine-readable reason: policy_always, storage_full, storage_unreachable, not_allowed, ... */
	readonly reason: string;
	constructor(reason: string, message: string) {
		super(message);
		this.name = 'RecordingUnavailable';
		this.reason = reason;
	}
}

let provider: RecordingProvider | null = null;

/** Sets what records sessions (the recording module does this); null for nothing */
export function setRecordingProvider(next: RecordingProvider | null): void {
	provider = next;
}

/**
 * A tap that never throws into the session: a failing recording must not
 * break the terminal or the screen it records.
 */
function guarded(tap: SessionTap): SessionTap {
	let ended = false;
	const call = (fn: () => void) => {
		if (ended) return;
		try {
			fn();
		} catch (err) {
			console.warn('[Recording] tap failed:', err);
		}
	};
	return {
		output: (bytes) => call(() => tap.output(bytes)),
		input: (bytes) => call(() => tap.input(bytes)),
		resize: (cols, rows) => call(() => tap.resize(cols, rows)),
		end: (reason) => {
			call(() => tap.end(reason));
			ended = true;
		}
	};
}

/** The tap of a session that opens now, null when nothing records it */
export function sessionTap(session: TapSession): SessionTap | null {
	if (!provider) return null;
	try {
		const tap = provider.tap(session);
		return tap ? guarded(tap) : null;
	} catch (err) {
		console.warn('[Recording] no tap:', err);
		return null;
	}
}

/**
 * Resolves when the session may start; rejects with RecordingUnavailable
 * when it must be recorded and can't be.
 */
export async function requireRecording(session: TapSession): Promise<void> {
	if (!provider) return;
	await provider.require(session);
}
