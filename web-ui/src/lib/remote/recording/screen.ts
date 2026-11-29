/**
 * A screen session recorded from the viewer's canvas: MediaRecorder makes
 * WebM, and every few seconds a piece goes up to the server
 * (upload.ts). The server writes the length into the file's header when
 * the recording ends, so the player can seek.
 */

import { RecordingUpload, type UploadHooks } from './upload.ts';

/** How often MediaRecorder hands over a piece */
export const PIECE_MS = 3000;

const TYPES = ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm'];

/** The WebM type this browser records, '' for its default */
export function recordingMime(): string {
	if (typeof MediaRecorder === 'undefined') return '';
	return TYPES.find((m) => MediaRecorder.isTypeSupported(m)) ?? '';
}

export interface ScreenRecorderOptions extends UploadHooks {
	canvas: HTMLCanvasElement;
	/** A recording the server already started (a session that must be recorded) */
	upload?: RecordingUpload;
	/** What to start when there is none */
	start?: { device_id: string; kind: 'screen' | 'rdp' | 'vnc' | 'mesh' };
	fps?: number;
}

function startOf(opts: ScreenRecorderOptions): NonNullable<ScreenRecorderOptions['start']> {
	if (!opts.start) throw new Error('No recording to start');
	return opts.start;
}

export class ScreenRecorder {
	readonly upload: RecordingUpload;
	private readonly recorder: MediaRecorder;
	private readonly started = Date.now();
	private stopping: Promise<void> | null = null;

	private constructor(upload: RecordingUpload, recorder: MediaRecorder) {
		this.upload = upload;
		this.recorder = recorder;
	}

	/** Starts the recording on the server (unless given) and the MediaRecorder */
	static async start(opts: ScreenRecorderOptions): Promise<ScreenRecorder> {
		const mime = recordingMime();
		const upload =
			opts.upload ??
			(await RecordingUpload.start({ ...startOf(opts), format: 'webm', mime: mime || 'video/webm' }, opts));
		let recorder: MediaRecorder;
		try {
			const stream = opts.canvas.captureStream(opts.fps ?? 15);
			recorder = new MediaRecorder(stream, mime ? { mimeType: mime } : {});
		} catch (err) {
			upload.abandon('recorder_failed');
			throw err;
		}
		const rec = new ScreenRecorder(upload, recorder);
		recorder.ondataavailable = (e) => {
			if (e.data && e.data.size > 0) upload.push(e.data, Date.now() - rec.started);
		};
		recorder.start(PIECE_MS);
		return rec;
	}

	get id(): string {
		return this.upload.id;
	}

	get recording(): boolean {
		return this.recorder.state === 'recording' && !this.stopping;
	}

	/** Stops recording; the last piece goes up and the recording ends */
	stop(reason = 'stopped'): Promise<void> {
		if (this.stopping) return this.stopping;
		this.stopping = new Promise<void>((resolve) => {
			const done = () => {
				void this.upload.finish(reason, Date.now() - this.started).finally(resolve);
			};
			if (this.recorder.state === 'inactive') {
				done();
				return;
			}
			this.recorder.addEventListener('stop', done, { once: true });
			try {
				this.recorder.stop();
			} catch {
				done();
			}
		});
		return this.stopping;
	}

	/** The page goes away: stop at once and end the recording without waiting */
	abandon(reason = 'page_closed'): void {
		try {
			if (this.recorder.state !== 'inactive') this.recorder.stop();
		} catch {
			/* stopped */
		}
		this.upload.abandon(reason);
	}
}
