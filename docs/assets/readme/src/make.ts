// Retakes the README's pictures in docs/assets/readme/ from a running console.
//
//   ND_URL=https://desk.fernhill-it.de ND_RESOLVE=desk.fernhill-it.de:443=127.0.0.1:25443 \
//     ND_ADMIN_PASSWORD_FILE=<file> node docs/assets/readme/src/make.ts
//   node docs/assets/readme/src/make.ts --no-shots      rebuild from the last raw screenshots
//   node docs/assets/readme/src/make.ts hero console     only these pictures
//
// The console should hold demo data with made-up names (neodesk-server's
// devseed demo, renamed to the sample company Fernhill IT as the website's
// screenshots are). The script signs in as ND_ADMIN_USER (default admin),
// takes each page at 1440 x 900 and a device scale of 2 into raw/ (not in
// git), then draws the hero and the four feature graphics with the logo's
// shapes behind the screenshots, and scales the plain screenshots of "More of
// the console" to 1600 x 1000. Everything comes in dark and light.
//
// ND_RESOLVE maps a host name and port to the address the browser reaches
// it at (comma-separated name:port=address:port), and certificate errors
// are ignored then: the website's shots console answers as
// https://desk.fernhill-it.de through its own HTTPS proxy.
//
// Playwright comes from PLAYWRIGHT_MODULE, or from web-ui/node_modules.
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const src = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(src, '../../../..');
const out = path.resolve(src, '..');
const rawDir = path.join(src, 'raw');
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || path.join(repo, 'web-ui/node_modules/playwright'));

const args = process.argv.slice(2);
const takeShots = !args.includes('--no-shots');
const only = args.filter((a) => !a.startsWith('--'));
const url = (p: string) => pathToFileURL(p).href;
const raw = (name: string, theme: string) => url(path.join(rawDir, `${name}-${theme}.png`));
const fonts = path.join(repo, 'web-ui/static/fonts');

// The console pages: path, and what to do before the picture
interface Page {
	path: string;
	wait: number;
	waitFor?: string;
	click?: string;
	sortById?: boolean;
	signedIn?: boolean;
	api?: [string, string][];
}
const PAGES: Record<string, Page> = {
	overview: { path: '/', api: [['POST', '/api/setup-guide/hide']], waitFor: 'h2:text-is("Client setup")', wait: 3000 },
	devices: { path: '/devices', waitFor: 'tbody tr', sortById: true, wait: 1500 },
	device: { path: '/devices', waitFor: 'tbody tr', sortById: true, click: 'tbody tr >> nth=0', wait: 1500 },
	registrations: { path: '/registrations', waitFor: 'tbody tr', wait: 1500 },
	'settings-auth': { path: '/settings?tab=auth', wait: 1500 },
	login: { path: '/login', signedIn: false, waitFor: 'input[type=password]', wait: 800 }
};

async function shoot(browser: any) {
	const BASE = (process.env.ND_URL || 'http://127.0.0.1:25080').replace(/\/$/, '');
	const pwFile = process.env.ND_ADMIN_PASSWORD_FILE;
	const password = pwFile ? fs.readFileSync(pwFile, 'utf8').trim() : process.env.ND_ADMIN_PASSWORD || '';
	if (!password) throw new Error('Set ND_ADMIN_PASSWORD_FILE (or ND_ADMIN_PASSWORD), or pass --no-shots');
	fs.mkdirSync(rawDir, { recursive: true });
	for (const theme of ['dark', 'light']) {
		const options = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: theme, locale: 'en-US', timezoneId: 'Europe/Berlin', ignoreHTTPSErrors: !!rules };
		const signedIn = await browser.newContext(options);
		const anonymous = await browser.newContext(options);
		const login = await signedIn.newPage();
		await login.goto(BASE + '/login');
		await login.locator('#username').fill(process.env.ND_ADMIN_USER || 'admin');
		await login.locator('input[type=password]').first().fill(password);
		await login.locator('button[type=submit]').first().click();
		await login.waitForURL((u: URL) => !u.pathname.startsWith('/login'), { timeout: 15000 });
		await login.close();
		for (const [name, p] of Object.entries(PAGES)) {
			const context = p.signedIn === false ? anonymous : signedIn;
			const page = await context.newPage();
			if (p.api) {
				// From a page, so the requests take the browser's host resolver rules
				await page.goto(BASE + '/api/auth/login-page');
				await page.evaluate(async (calls: [string, string][]) => {
					const { csrf_token: csrfToken } = await (await fetch('/api/auth/login-page')).json();
					for (const [method, to] of calls) await fetch(to, { method, headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' }, body: '{}' });
				}, p.api);
			}
			await page.goto(BASE + p.path);
			await page.waitForLoadState('load');
			if (p.waitFor) await page.locator(p.waitFor).first().waitFor({ timeout: 15000 });
			// Sorted by ID, so the list starts at the same device every time
			if (p.sortById) await page.locator('thead >> role=button[name=/^ID/]').click();
			if (p.click) await page.locator(p.click).first().click();
			await page.waitForTimeout(p.wait);
			await page.mouse.move(0, 899);
			await page.evaluate(() => document.activeElement instanceof HTMLElement && document.activeElement.blur());
			await page.screenshot({ path: path.join(rawDir, `${name}-${theme}.png`) });
			await page.close();
			console.log('took', name, theme);
		}
		await signedIn.close();
		await anonymous.close();
	}
}

type Theme = Record<string, string>;
const THEMES: Record<string, Theme> = {
	dark: { bg: '#141616', text: '#e4e7e7', muted: '#a3abad', rule: '#2c3131', sq: '#58a6ff', ci: '#a3e635', ov: '#3fd0c4', blue: '#58a6ff', lime: '#a3e635', teal: '#3fd0c4', term: '#0b0c0c' },
	light: { bg: '#ffffff', text: '#1b1e1f', muted: '#566064', rule: '#dde1e2', sq: '#1f6feb', ci: '#4d8f06', ov: '#0f9e96', blue: '#1f6feb', lime: '#3d7a06', teal: '#0b7a74', term: '#1b1e1f' }
};

// The logo's two shapes, placed freely: square (x, y, size), circle (cx, cy, r), in px
function shapes(id: string, sq: number[], ci: number[]) {
	const rect = `x="${sq[0]}" y="${sq[1]}" width="${sq[2]}" height="${sq[2]}" rx="${sq[2] * 0.3125}"`;
	const circle = `cx="${ci[0]}" cy="${ci[1]}" r="${ci[2]}"`;
	return `<svg class="shapes" width="100%" height="100%"><defs><clipPath id="${id}"><circle ${circle}/></clipPath></defs>
		<rect class="sq" ${rect}/><circle class="ci" ${circle}/><rect class="ov" ${rect} clip-path="url(#${id})"/></svg>`;
}

// A window onto a 1440 x 900 screenshot: shows the region (sx, sy, sw, sh) at the given width
function crop(img: string, sx: number, sy: number, sw: number, sh: number, width: number, style: string) {
	const k = width / sw;
	return `<div class="shot" style="width:${width}px;height:${sh * k}px;${style}"><img src="${img}" style="width:${1440 * k}px;margin:${-sy * k}px 0 0 ${-sx * k}px"></div>`;
}

function page(t: Theme, w: number, h: number, body: string) {
	return `<!doctype html><meta charset="utf-8"><style>
@font-face { font-family: "Funnel Display"; src: url("${url(path.join(src, 'FunnelDisplay-Bold.ttf'))}"); font-weight: 700; }
@font-face { font-family: "IBM Plex Sans"; src: url("${url(path.join(fonts, 'IBMPlexSans-latin.woff2'))}"); font-weight: 100 700; }
@font-face { font-family: "IBM Plex Mono"; src: url("${url(path.join(fonts, 'IBMPlexMono-latin-400.woff2'))}"); font-weight: 400; }
* { box-sizing: border-box; margin: 0; }
html, body { width: ${w}px; height: ${h}px; background: transparent; }
.card { position: relative; width: ${w}px; height: ${h}px; overflow: hidden; border-radius: 4px; background: ${t.bg}; color: ${t.text}; font-family: "IBM Plex Sans", sans-serif; }
.shapes { position: absolute; inset: 0; }
.sq { fill: ${t.sq}; } .ci { fill: ${t.ci}; } .ov { fill: ${t.ov}; }
.shot { position: absolute; overflow: hidden; border: 1px solid ${t.rule}; border-radius: 4px; background: ${t.bg}; }
.shot img { display: block; max-width: none; }
.logo { position: absolute; left: 72px; top: 64px; height: 40px; }
h1, h2 { position: absolute; left: 68px; font-family: "Funnel Display", sans-serif; font-weight: 700; letter-spacing: -0.045em; line-height: 0.94; }
h1 { font-size: 68px; } h2 { font-size: 58px; }
p { position: absolute; left: 72px; font-size: 21px; line-height: 1.45; color: ${t.muted}; }
.blue { color: ${t.blue}; } .lime { color: ${t.lime}; } .teal { color: ${t.teal}; }
.term { position: absolute; border-radius: 4px; background: ${t.term}; color: #e4e7e7; padding: 26px 30px 28px; font-family: "IBM Plex Mono", monospace; font-size: 17px; line-height: 2.1; white-space: pre; }
.term i { font-style: normal; color: #58a6ff; }
</style><div class="card">${body}</div>`;
}

// The Docker commands of the README's Install section
const GRAPHICS: Record<string, (t: Theme, theme: string) => string> = {
	hero: (t, theme) => page(t, 1280, 600,
		shapes('h', [560, 196, 430], [968, 208, 196]) +
		crop(raw('devices', theme), 0, 0, 1440, 900, 900, 'left:650px;top:236px') +
		`<img class="logo" src="${url(path.join(src, `logo-on-${theme}.svg`))}">
		<h1 style="top:176px;width:470px">Your <span class="blue">own</span> remote desktop server</h1>
		<p style="top:436px;width:420px">Self-hosted, and it works with the RustDesk client you already have.</p>`),
	server: (t) => page(t, 1280, 520,
		shapes('s', [720, 40, 470], [1260, 60, 104]) +
		`<h2 style="top:150px;width:450px">One binary on <span class="blue">your server</span></h2>
		<p style="top:300px;width:440px">Signal, relay, API and the web console run in one Go program. RustDesk's own server needs two.</p>
		<div class="term" style="left:560px;top:150px;font-size:14px"><i>$ </i>curl -fsSL https://neode.sk/install/docker-compose.quick.single.yml \\
    -o docker-compose.yml
<i>$ </i>docker compose up -d
<i>$ </i>docker compose exec neodesk neodesk-show-admin-credentials</div>`),
	client: (t, theme) => page(t, 1280, 620,
		shapes('c', [600, 400, 190], [960, 310, 290]) +
		crop(raw('overview', theme), 1040, 146, 400, 560, 470, 'left:720px;top:40px') +
		`<h2 style="top:190px;width:560px">Works with the <span class="lime">RustDesk client</span></h2>
		<p style="top:350px;width:480px">There is no other client to install. The console shows the four values a client needs, each with a copy button.</p>`),
	console: (t, theme) => page(t, 1280, 720,
		shapes('l', [840, 130, 280], [1085, 165, 140]) +
		crop(raw('devices', theme), 0, 0, 1440, 620, 1136, 'left:72px;top:286px') +
		`<h2 style="top:64px;width:700px">Every device in <span class="teal">one list</span></h2>
		<p style="top:196px;width:640px">Search by ID, name, user or platform. Put devices in folders and groups, and give them your own tags.</p>`),
	device: (t, theme) => page(t, 1280, 620,
		shapes('d', [760, 250, 400], [1090, 200, 180]) +
		crop(raw('device', theme), 880, 0, 560, 900, 420, 'left:690px;top:60px') +
		`<h2 style="top:190px;width:560px">Open a device and <span class="teal">connect</span></h2>
		<p style="top:350px;width:470px">A device's page shows what it is and what it is doing. Connect from there, in the RustDesk client or in the browser.</p>`)
};

// Plain screenshots for "More of the console", scaled to 1600 px wide
const SHOTS = ['overview', 'devices', 'device', 'registrations', 'settings-auth', 'login'];

const rules = (process.env.ND_RESOLVE || '')
	.split(',')
	.filter(Boolean)
	.map((r: string) => `MAP ${r.replace('=', ' ')}`)
	.join(', ');
const browser = await chromium.launch(rules ? { args: [`--host-resolver-rules=${rules}`] } : {});
try {
	if (takeShots) await shoot(browser);
	for (const theme of ['dark', 'light']) {
		const t = THEMES[theme];
		for (const [name, build] of Object.entries(GRAPHICS)) {
			if (only.length && !only.includes(name)) continue;
			const html = build(t, theme);
			const [, w, h] = html.match(/html, body \{ width: (\d+)px; height: (\d+)px/)!;
			const p = await browser.newPage({ viewport: { width: +w, height: +h }, deviceScaleFactor: 2 });
			const file = path.join(src, `.tmp-${name}.html`);
			fs.writeFileSync(file, html);
			await p.goto(url(file));
			await p.evaluate(() => document.fonts.ready);
			await p.screenshot({ path: path.join(out, `${name}-${theme}.png`), omitBackground: true });
			await p.close();
			fs.unlinkSync(file);
			console.log('wrote', `${name}-${theme}.png`);
		}
		for (const name of SHOTS) {
			if (only.length && !only.includes('shots')) continue;
			const p = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
			const file = path.join(src, '.tmp-shot.html');
			fs.writeFileSync(file, `<!doctype html><style>*{margin:0}img{display:block;width:1600px;height:1000px}</style><img src="${raw(name, theme)}">`);
			await p.goto(url(file));
			await p.screenshot({ path: path.join(out, `screen-${name}-${theme}.png`) });
			await p.close();
			fs.unlinkSync(file);
			console.log('wrote', `screen-${name}-${theme}.png`);
		}
	}
} finally {
	await browser.close();
}
