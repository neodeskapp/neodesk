/**
 * Receivers a test runs itself, for what the console sends out: a mail
 * server that takes every message, and an HTTP server that keeps every
 * request. Both listen on every interface of the machine the tests run
 * on, because the console under test is another machine (a container
 * beside the runner, or on the same docker network).
 */
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';

export interface Mail {
	from: string;
	to: string[];
	/** Headers and body as sent, soft line breaks of quoted-printable joined */
	raw: string;
}

export interface MailSink {
	port: number;
	mails: Mail[];
	close: () => Promise<void>;
}

/** Quoted-printable as text: soft line breaks removed, =XX decoded as UTF-8 */
export function unquote(raw: string): string {
	const joined = raw.replace(/=\r?\n/g, '');
	const bytes: number[] = [];
	for (let i = 0; i < joined.length; i++) {
		const hex = joined[i] === '=' ? joined.slice(i + 1, i + 3) : '';
		if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
			bytes.push(parseInt(hex, 16));
			i += 2;
		} else bytes.push(...Buffer.from(joined[i] ?? '', 'utf8'));
	}
	return Buffer.from(bytes).toString('utf8');
}

/**
 * A mail server that accepts every message without sign-in or TLS and
 * keeps it. It speaks just enough SMTP for one sender: EHLO, MAIL, RCPT,
 * DATA, RSET, NOOP, QUIT.
 */
export async function mailSink(): Promise<MailSink> {
	const mails: Mail[] = [];
	const sockets = new Set<net.Socket>();
	const server = net.createServer((socket) => {
		sockets.add(socket);
		socket.on('close', () => sockets.delete(socket));
		socket.on('error', () => undefined);
		socket.setEncoding('utf8');
		let buffer = '';
		let inData = false;
		let mail: Mail = { from: '', to: [], raw: '' };
		const say = (line: string) => socket.write(line + '\r\n');
		say('220 e2e mail sink');
		socket.on('data', (chunk: string) => {
			buffer += chunk;
			for (;;) {
				if (inData) {
					const end = buffer.indexOf('\r\n.\r\n');
					if (end < 0) return;
					mail.raw = buffer.slice(0, end).replace(/^\.\./gm, '.');
					buffer = buffer.slice(end + 5);
					mails.push(mail);
					mail = { from: '', to: [], raw: '' };
					inData = false;
					say('250 kept');
					continue;
				}
				const eol = buffer.indexOf('\r\n');
				if (eol < 0) return;
				const line = buffer.slice(0, eol);
				buffer = buffer.slice(eol + 2);
				const verb = line.slice(0, 4).toUpperCase();
				if (verb === 'EHLO') say('250-e2e\r\n250 8BITMIME');
				else if (verb === 'HELO') say('250 e2e');
				else if (verb === 'MAIL') {
					mail.from = /<([^>]*)>/.exec(line)?.[1] ?? '';
					say('250 ok');
				} else if (verb === 'RCPT') {
					mail.to.push(/<([^>]*)>/.exec(line)?.[1] ?? '');
					say('250 ok');
				} else if (verb === 'DATA') {
					inData = true;
					say('354 go on');
				} else if (verb === 'QUIT') {
					say('221 bye');
					socket.end();
				} else say('250 ok');
			}
		});
	});
	await new Promise<void>((done) => server.listen(0, '0.0.0.0', done));
	return {
		port: (server.address() as net.AddressInfo).port,
		mails,
		close: () =>
			new Promise<void>((done) => {
				for (const s of sockets) s.destroy();
				server.close(() => done());
			})
	};
}

export interface Hit {
	method: string;
	path: string;
	headers: http.IncomingHttpHeaders;
	body: string;
}

export interface HttpSink {
	port: number;
	hits: Hit[];
	close: () => Promise<void>;
}

/** An HTTP server that answers 200 to everything and keeps what it got */
export async function httpSink(): Promise<HttpSink> {
	const hits: Hit[] = [];
	const server = http.createServer((req, res) => {
		const chunks: Buffer[] = [];
		req.on('data', (c: Buffer) => chunks.push(c));
		req.on('end', () => {
			hits.push({
				method: req.method ?? '',
				path: req.url ?? '',
				headers: req.headers,
				body: Buffer.concat(chunks).toString('utf8')
			});
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end('{"id":"e2e"}');
		});
	});
	await new Promise<void>((done) => server.listen(0, '0.0.0.0', done));
	return {
		port: (server.address() as net.AddressInfo).port,
		hits,
		close: () =>
			new Promise<void>((done) => {
				server.closeAllConnections();
				server.close(() => done());
			})
	};
}

/**
 * The addresses the console under test may reach this machine at, most
 * likely first: E2E_CALLBACK_HOST when set, the addresses the console saw
 * requests come from (`seen`), then this machine's own IPv4 addresses.
 */
export function ownAddresses(seen: readonly string[] = []): string[] {
	const out: string[] = [];
	const add = (a: string | undefined) => {
		const v = (a ?? '').trim().replace(/^::ffff:/, '');
		if (v && !v.includes(':') && !v.startsWith('127.') && !out.includes(v)) out.push(v);
	};
	add(process.env.E2E_CALLBACK_HOST);
	for (const a of seen) add(a);
	for (const list of Object.values(os.networkInterfaces()))
		for (const i of list ?? []) if (i.family === 'IPv4' && !i.internal) add(i.address);
	return out;
}

/** Waits until `ready` answers something, asking every 500 ms, at most `ms` */
export async function until<T>(ready: () => T | undefined | false, ms: number): Promise<T | undefined> {
	const end = Date.now() + ms;
	for (;;) {
		const got = ready();
		if (got) return got;
		if (Date.now() > end) return undefined;
		await new Promise((r) => setTimeout(r, 500));
	}
}
