/**
 * The session watermark: the name of the person connected, the current
 * time and the device ID, repeated over the picture. The rule of the
 * device turns it on (GET /api/recordings/rule, "watermark"); the viewer
 * then shows it over the picture (viewer/Watermark.svelte) and records a
 * canvas that has it drawn in (WatermarkCompositor), so the WebM file
 * carries it too. Nothing in the viewer turns it off.
 */

/** Who and what the watermark names */
export interface WatermarkInfo {
	/** The signed-in operator, or a guest link's guest */
	name: string;
	deviceId: string;
}

const pad = (n: number) => String(n).padStart(2, '0');

/**
 * The time as the watermark shows it: local date and time to the second
 * with the offset from UTC, the same in every language, so a recording
 * says when it was made without knowing where.
 */
export function watermarkTime(now: Date): string {
	const off = -now.getTimezoneOffset();
	const sign = off < 0 ? '-' : '+';
	const abs = Math.abs(off);
	return (
		`${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ` +
		`${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())} ` +
		`UTC${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
	);
}

/** The watermark's lines: name, time, device ID */
export function watermarkLines(info: WatermarkInfo, now: Date): string[] {
	return [info.name, watermarkTime(now), info.deviceId].filter((l) => l !== '');
}

/** The angle of the repeated text, in radians */
const ANGLE = (-24 * Math.PI) / 180;

/**
 * Draws the watermark over a picture of width by height that is already
 * on ctx: the lines repeated across it at an angle, light text with a dark
 * edge, so it reads on dark and on light screens.
 */
export function drawWatermark(
	ctx: CanvasRenderingContext2D,
	width: number,
	height: number,
	lines: string[]
): void {
	if (!lines.length || width <= 0 || height <= 0) return;
	const size = Math.max(12, Math.round(Math.min(width, height) / 36));
	const lineHeight = Math.round(size * 1.3);
	ctx.save();
	ctx.font = `600 ${size}px system-ui, sans-serif`;
	ctx.textAlign = 'center';
	ctx.textBaseline = 'middle';
	ctx.lineJoin = 'round';
	ctx.lineWidth = Math.max(2, size / 6);
	ctx.strokeStyle = 'rgba(0, 0, 0, 0.32)';
	ctx.fillStyle = 'rgba(255, 255, 255, 0.38)';
	const widest = Math.max(...lines.map((l) => ctx.measureText(l).width || l.length * size * 0.6));
	const stepX = Math.max(widest + size * 4, size * 12);
	const stepY = lines.length * lineHeight + size * 3;
	// The rotated grid has to cover the corners of the picture too
	const reach = Math.hypot(width, height);
	ctx.translate(width / 2, height / 2);
	ctx.rotate(ANGLE);
	let row = 0;
	for (let y = -reach / 2; y <= reach / 2; y += stepY, row++) {
		// Every other row is shifted by half a step, like bricks
		const shift = row % 2 ? stepX / 2 : 0;
		for (let x = -reach / 2 - shift; x <= reach / 2; x += stepX) {
			lines.forEach((line, i) => {
				const ly = y + (i - (lines.length - 1) / 2) * lineHeight;
				ctx.strokeText(line, x, ly);
				ctx.fillText(line, x, ly);
			});
		}
	}
	ctx.restore();
}

/**
 * A canvas that shows the session's canvas with the watermark drawn over
 * it, redrawn fps times a second. The recorder records this canvas instead
 * of the session's, so the recording carries the watermark. It follows
 * the session canvas's size.
 */
export class WatermarkCompositor {
	readonly canvas: HTMLCanvasElement;
	private readonly ctx: CanvasRenderingContext2D;
	private readonly source: HTMLCanvasElement;
	private readonly info: WatermarkInfo;
	private readonly now: () => Date;
	private timer: ReturnType<typeof setInterval> | null = null;

	constructor(
		source: HTMLCanvasElement,
		info: WatermarkInfo,
		opts: { fps?: number; now?: () => Date; canvas?: HTMLCanvasElement } = {}
	) {
		this.source = source;
		this.info = info;
		this.now = opts.now ?? (() => new Date());
		this.canvas = opts.canvas ?? document.createElement('canvas');
		const ctx = this.canvas.getContext('2d');
		if (!ctx) throw new Error('The browser cannot draw the watermark');
		this.ctx = ctx;
		this.draw();
		const fps = Math.max(1, opts.fps ?? 15);
		this.timer = setInterval(() => this.draw(), Math.round(1000 / fps));
	}

	/** One frame: the session's picture, then the watermark over it */
	draw(): void {
		const w = this.source.width || 1;
		const h = this.source.height || 1;
		if (this.canvas.width !== w) this.canvas.width = w;
		if (this.canvas.height !== h) this.canvas.height = h;
		const ctx = this.ctx;
		ctx.fillStyle = '#000';
		ctx.fillRect(0, 0, w, h);
		ctx.drawImage(this.source, 0, 0, w, h);
		drawWatermark(ctx, w, h, watermarkLines(this.info, this.now()));
	}

	stop(): void {
		if (this.timer) clearInterval(this.timer);
		this.timer = null;
	}
}
