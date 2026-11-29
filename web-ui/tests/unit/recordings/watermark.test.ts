/**
 * The session watermark (src/lib/remote/recording/watermark.ts): the
 * overlay over the viewer's picture (viewer/Watermark.svelte) and the
 * canvas the screen recorder records (recording/screen.ts). With the
 * watermark on, the frames that go into MediaRecorder carry the operator's
 * name, the time and the device ID; with it off, the session's canvas is
 * recorded as it is.
 */
import { render } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { ScreenRecorder } from '../../../src/lib/remote/recording/screen.ts';
import type { RecordingUpload } from '../../../src/lib/remote/recording/upload.ts';
import { watermarkTime } from '../../../src/lib/remote/recording/watermark.ts';
import Watermark from '../../../src/lib/remote/viewer/Watermark.svelte';

const info = { name: 'Anna Admin', deviceId: '987654321' };

describe('the overlay over the picture', () => {
	beforeEach(() => {
		vi.useFakeTimers();
	});
	afterEach(() => {
		vi.useRealTimers();
	});

	test('shows the name, the time and the device ID, and the time goes on every second', async () => {
		let t = new Date(2026, 10, 29, 14, 5, 9);
		const { container } = render(Watermark, { info, now: () => t });
		const text = () => container.querySelector('[data-watermark]')?.textContent ?? '';
		expect(text()).toContain('Anna Admin');
		expect(text()).toContain('987654321');
		expect(text()).toContain(watermarkTime(t));
		expect(watermarkTime(t)).toMatch(/^2026-11-29 14:05:09 UTC[+-]\d\d:\d\d$/);

		t = new Date(2026, 10, 29, 14, 5, 10);
		await vi.advanceTimersByTimeAsync(1000);
		expect(text()).toContain(watermarkTime(t));
		expect(text()).not.toContain('14:05:09');
	});

	test('has no control to hide it and lets the pointer through', () => {
		const { container } = render(Watermark, { info });
		const mark = container.querySelector('[data-watermark]') as HTMLElement;
		expect(mark).not.toBeNull();
		expect(mark.querySelectorAll('button, input, a, [tabindex]')).toHaveLength(0);
		expect(mark.getAttribute('aria-hidden')).toBe('true');
	});
});

/* ── The recorded frames ── */

interface FakeContext {
	canvas: HTMLCanvasElement;
	texts: string[];
	images: unknown[];
}

const contexts: FakeContext[] = [];
const recorded: { stream: { canvas: HTMLCanvasElement } }[] = [];

class FakeRecorder {
	static isTypeSupported = () => false;
	state = 'inactive';
	ondataavailable: ((e: { data: Blob }) => void) | null = null;
	constructor(public stream: { canvas: HTMLCanvasElement }) {
		recorded.push(this);
	}
	start() {
		this.state = 'recording';
	}
	private onstop: (() => void) | null = null;
	stop() {
		this.state = 'inactive';
		this.onstop?.();
	}
	addEventListener(_type: 'stop', fn: () => void) {
		this.onstop = fn;
	}
}

function fakeUpload(): RecordingUpload {
	return {
		id: 'rec-1',
		push: vi.fn(),
		finish: vi.fn(async () => {}),
		abandon: vi.fn()
	} as unknown as RecordingUpload;
}

describe('the recording', () => {
	beforeEach(() => {
		contexts.length = 0;
		recorded.length = 0;
		vi.stubGlobal('MediaRecorder', FakeRecorder);
		// jsdom draws nothing: each canvas gets a context that writes down what is drawn
		vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(function (
			this: HTMLCanvasElement
		) {
			const c: FakeContext = { canvas: this, texts: [], images: [] };
			contexts.push(c);
			return {
				canvas: this,
				save() {},
				restore() {},
				translate() {},
				rotate() {},
				fillRect() {},
				strokeText() {},
				fillText(text: string) {
					c.texts.push(text);
				},
				drawImage(img: unknown) {
					c.images.push(img);
				},
				measureText: (text: string) => ({ width: text.length * 7 })
			} as unknown as CanvasRenderingContext2D;
		} as never);
		HTMLCanvasElement.prototype.captureStream = function (this: HTMLCanvasElement) {
			return { canvas: this } as unknown as MediaStream;
		};
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	function screen(): HTMLCanvasElement {
		const canvas = document.createElement('canvas');
		canvas.width = 1280;
		canvas.height = 720;
		return canvas;
	}

	test('with the watermark on, the frames going into the recorder carry the name, the time and the device ID', async () => {
		const source = screen();
		const rec = await ScreenRecorder.start({ canvas: source, upload: fakeUpload(), watermark: info });
		expect(recorded).toHaveLength(1);
		const into = recorded[0]!.stream.canvas;
		expect(into).not.toBe(source);
		const frame = contexts.find((c) => c.canvas === into);
		expect(frame).toBeDefined();
		// The session's picture first, then the watermark over it
		expect(frame!.images).toContain(source);
		expect(frame!.texts).toContain('Anna Admin');
		expect(frame!.texts).toContain('987654321');
		expect(frame!.texts.some((t) => /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC/.test(t))).toBe(true);
		expect(into.width).toBe(1280);
		expect(into.height).toBe(720);
		await rec.stop();
	});

	test('with the watermark off, the session canvas is recorded as it is and nothing is drawn on it', async () => {
		const source = screen();
		const rec = await ScreenRecorder.start({ canvas: source, upload: fakeUpload(), watermark: null });
		expect(recorded).toHaveLength(1);
		expect(recorded[0]!.stream.canvas).toBe(source);
		expect(contexts.flatMap((c) => c.texts)).toEqual([]);
		await rec.stop();
	});
});
