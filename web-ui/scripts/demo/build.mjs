/* eslint-disable no-console -- a command-line tool that reports its progress */
/**
 * Puts the demo's data next to a demo build (ND_DEMO=1 npm run build):
 *
 *   node scripts/demo/build.mjs [demo/snapshot.json.gz] [build]
 *
 * From the recording (crawl.mjs) it writes
 * - build/demo/data.json: the API answers the demo's server replays
 * - build/demo/strings/<lang>.json: the console's strings, one file each, with
 *   the demo's own (strings.json)
 * - the server's own files the pages load by address (the boot script,
 *   branding.css, flags, OS icons, avatars), at their paths
 *
 * and tidies the recording on the way: the test accounts go, devices get
 * addresses that look like a real network, and the boot script starts no
 * requests of its own (the demo's server isn't running yet when it runs).
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const SRC = process.argv[2] ?? 'demo/snapshot.json.gz';
const OUT = process.argv[3] ?? 'build';

const raw = fs.readFileSync(SRC);
const snap = JSON.parse((SRC.endsWith('.gz') ? zlib.gunzipSync(raw) : raw).toString('utf8'));
const { capturedAt, answers } = snap;

/* ── Tidy ── */

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
/** Accounts the test stack makes for its own tests */
const testAccount = (o) => isObj(o) && typeof o.username === 'string' && /^e2e_/.test(o.username);

function hash(s) {
	let h = 2166136261;
	for (const c of String(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
	return h;
}
/** An address on one of the sample company's sites, the same for a device every time */
function addressFor(id) {
	const h = hash(id);
	const nets = ['192.168.10', '192.168.20', '10.40.1', '172.16.8'];
	return `${nets[h % nets.length]}.${20 + ((h >> 8) % 200)}`;
}
const LOOPBACK = /^(127\.0\.0\.1|::1|::ffff:127\.0\.0\.1)$/;
const IDS = ['id', 'device_id', 'deviceId', 'peer_id', 'peerId', 'hostname'];

function tidy(v, owner) {
	if (Array.isArray(v)) return v.filter((x) => !testAccount(x)).map((x) => tidy(x, owner));
	if (!isObj(v)) return v;
	const ownId = IDS.map((k) => v[k]).find((x) => x !== undefined && x !== null && x !== '') ?? owner;
	const out = {};
	for (const [k, x] of Object.entries(v)) {
		if (typeof x === 'string' && LOOPBACK.test(x) && ownId !== undefined) out[k] = addressFor(ownId);
		else out[k] = tidy(x, ownId);
	}
	return out;
}

/* ── Write ── */

const write = (rel, data) => {
	const file = path.join(OUT, rel);
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, data);
};

/** The demo's own strings (the bar, the sign-in hint), under demo.* in each language */
const DEMO_STRINGS = JSON.parse(fs.readFileSync(new URL('./strings.json', import.meta.url), 'utf8'));

const data = {};
let files = 0;
let strings = 0;
for (const [key, a] of Object.entries(answers)) {
	const [p] = key.split('?');
	if (/^\/e2e_|\/users\/\d+\b/.test(p) && testAccount(a.body?.data ?? a.body?.user ?? a.body)) continue;
	const lang = /^\/api\/console\/strings\/([\w-]+)$/.exec(p);
	if (lang) {
		if (a.status === 200) {
			const body = { ...a.body, demo: DEMO_STRINGS[lang[1]] ?? DEMO_STRINGS.en };
			write(`demo/strings/${lang[1]}.json`, JSON.stringify(body));
			strings++;
		}
		continue;
	}
	if (p === '/console-boot.js') {
		// No early requests: the demo's server answers them once the app runs
		const boot = String(a.body)
			.replace(/\n\s*window\.__ND_BOOT__\.strings = fetch\([^;]*\);/, '')
			.replace(/\n\s*if \(!isPublic\) window\.__ND_BOOT__\.session = fetch\([^;]*\);/, '');
		if (/fetch\(/.test(boot))
			throw new Error('console-boot.js still starts a request; update the patterns in build.mjs');
		write('console-boot.js', boot);
		files++;
		continue;
	}
	const isJson = /json/.test(a.type);
	if (p.startsWith('/api/') && isJson) {
		data[key] = { ...a, body: tidy(a.body) };
		continue;
	}
	// Files the pages load by address (<img src>, <link href>); API files stay in the data too
	if (a.status === 200) {
		const body =
			isObj(a.body) && typeof a.body.base64 === 'string'
				? Buffer.from(a.body.base64, 'base64')
				: String(a.body);
		write(p.replace(/^\//, ''), body);
		files++;
		if (p.startsWith('/api/')) data[key] = a;
	}
}

write('demo/data.json', JSON.stringify({ capturedAt, answers: data }));
console.log(`demo: ${Object.keys(data).length} answers, ${strings} languages, ${files} files in ${OUT}`);
