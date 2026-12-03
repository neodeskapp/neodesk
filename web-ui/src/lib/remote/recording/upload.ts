/**
 * The upload of one recording to the server while the session runs: the
 * recording is started on the server, every piece the recorder hands over
 * goes up in order, and the end closes it. Pieces wait in a queue while a
 * request is out; small ones go up together. A piece that fails is sent
 * again with a growing pause, and when the server says it has more or less
 * than the viewer thinks (a piece that arrived although its answer got
 * lost), the upload goes on from the server's size. A closed tab loses
 * only the pieces that were still in the queue: the server ends the
 * recording itself after two minutes without a piece.
 */

import { ApiError } from '#lib/api/client.ts';
import {
	endRecording,
	startGuestRecording,
	startRecording,
	uploadPiece,
	type Recording,
	type StartInput
} from '#lib/api/recordings.ts';

/** The most bytes one request carries */
const BATCH_MAX = 4 << 20;
/** How long an upload may fail before the session is told */
export const FAIL_AFTER_MS = 30_000;

export interface UploadHooks {
	/**
	 * The upload can't go on: the storage is full, or it failed for
	 * FAIL_AFTER_MS. With a session that must be recorded, the session ends.
	 */
	onFail?: (err: Error) => void;
	/** Clock (tests) */
	now?: () => number;
	/** Pause before a retry (tests) */
	wait?: (ms: number) => Promise<void>;
	/** A guest link's session: the recording is started with the guest link and uploads with its own token */
	guest?: boolean;
}

interface Piece {
	blob: Blob;
	ms: number;
}

/** Codes after which a retry can't help */
const FINAL_CODES = new Set([
	'recording_storage_full',
	'recording_not_found',
	'recording_ended',
	'recording_not_yours',
	'recording_key_missing',
	'recording_piece_too_large'
]);

export class RecordingUpload {
	readonly recording: Recording;
	/** The bytes the server has */
	private sent = 0;
	private queue: Piece[] = [];
	private running: Promise<void> | null = null;
	private failed: Error | null = null;
	private failingSince = 0;
	private ended = false;
	private lastMs = 0;
	private readonly hooks: UploadHooks;
	/** A guest recording's upload token, '' for an account's */
	private readonly token: string;

	private constructor(recording: Recording, hooks: UploadHooks, token = '') {
		this.recording = recording;
		this.hooks = hooks;
		this.token = token;
	}

	/** Starts a recording on the server; throws the server's refusal (ApiError) */
	static async start(input: StartInput, hooks: UploadHooks = {}): Promise<RecordingUpload> {
		if (hooks.guest) {
			const out = await startGuestRecording(input);
			return new RecordingUpload(out.recording, hooks, out.upload_token);
		}
		const out = await startRecording(input);
		return new RecordingUpload(out.recording, hooks);
	}

	get id(): string {
		return this.recording.id;
	}

	/** The upload failed for good */
	get broken(): Error | null {
		return this.failed;
	}

	/** Bytes the server has */
	get uploaded(): number {
		return this.sent;
	}

	/** The next piece of the file; mediaMs is the recording's length up to its end */
	push(piece: Blob | Uint8Array, mediaMs: number): void {
		if (this.ended || this.failed) return;
		const blob = piece instanceof Blob ? piece : new Blob([piece as BlobPart]);
		if (!blob.size) return;
		this.lastMs = Math.max(this.lastMs, mediaMs);
		this.queue.push({ blob, ms: mediaMs });
		this.kick();
	}

	private kick(): void {
		if (!this.running) {
			this.running = this.drain().finally(() => {
				this.running = null;
				if (this.queue.length && !this.failed) this.kick();
			});
		}
	}

	private now(): number {
		return this.hooks.now ? this.hooks.now() : Date.now();
	}

	private wait(ms: number): Promise<void> {
		return this.hooks.wait ? this.hooks.wait(ms) : new Promise((r) => setTimeout(r, ms));
	}

	/** Takes pieces off the queue up to BATCH_MAX bytes */
	private batch(): Piece {
		const parts: Blob[] = [];
		let size = 0;
		let ms = 0;
		while (this.queue.length) {
			const next = this.queue[0];
			if (!next || (parts.length && size + next.blob.size > BATCH_MAX)) break;
			parts.push(next.blob);
			size += next.blob.size;
			ms = next.ms;
			this.queue.shift();
		}
		const only = parts.length === 1 ? parts[0] : undefined;
		return { blob: only ?? new Blob(parts), ms };
	}

	private fail(err: Error): void {
		if (this.failed) return;
		this.failed = err;
		this.queue = [];
		this.hooks.onFail?.(err);
	}

	private async drain(): Promise<void> {
		let pause = 500;
		let current: Piece | null = null;
		while (!this.failed) {
			if (!current) {
				if (!this.queue.length) return;
				current = this.batch();
			}
			const piece: Piece = current;
			try {
				const out = await uploadPiece(this.id, this.sent, piece.blob, piece.ms, this.token || undefined);
				this.sent = out.size_bytes;
				current = null;
				pause = 500;
				this.failingSince = 0;
				continue;
			} catch (err) {
				const e = err instanceof Error ? err : new Error(String(err));
				if (err instanceof ApiError && err.code === 'recording_piece_order') {
					const have = Number((err.data as { size_bytes?: unknown } | null)?.size_bytes);
					if (Number.isFinite(have) && have >= this.sent && have <= this.sent + piece.blob.size) {
						// The server took part of it already: go on from its size
						current =
							have === this.sent + piece.blob.size
								? null
								: { ms: piece.ms, blob: piece.blob.slice(have - this.sent) };
						this.sent = have;
						continue;
					}
					this.fail(e);
					return;
				}
				if (
					err instanceof ApiError &&
					(FINAL_CODES.has(err.code ?? '') || err.status === 403 || err.status === 404)
				) {
					this.fail(e);
					return;
				}
				if (!this.failingSince) this.failingSince = this.now();
				if (this.now() - this.failingSince >= FAIL_AFTER_MS) {
					this.fail(e);
					return;
				}
				await this.wait(pause);
				pause = Math.min(pause * 2, 8000);
			}
		}
	}

	/** Waits until every piece in the queue is on the server (or the upload failed) */
	async flush(): Promise<void> {
		while (this.running) await this.running;
	}

	/** Uploads what is left and ends the recording */
	async finish(reason: string, durationMs?: number): Promise<void> {
		if (this.ended) return;
		await this.flush();
		this.ended = true;
		try {
			await endRecording(this.id, durationMs ?? this.lastMs, reason, false, this.token || undefined);
		} catch {
			/* the server ends it itself after two minutes without a piece */
		}
	}

	/** The page goes away: end the recording without waiting for the queue */
	abandon(reason: string): void {
		if (this.ended) return;
		this.ended = true;
		void endRecording(this.id, this.lastMs, reason, true, this.token || undefined).catch(() => {});
	}
}
