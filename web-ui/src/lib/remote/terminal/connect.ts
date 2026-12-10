/**
 * The terminal session of the viewer as a TerminalConnect for the
 * console's terminal widget (lib/ui/Terminal.svelte, terminal.ts): the
 * widget owns the screen, the keyboard, the scrollback, copy and paste and
 * Reconnect; this connects it to the device over RDTerminalConnection.
 *
 * viewerTerminal records it as the console's other terminals are
 * (lib/remote/recording/connect.ts, recordedConnect): it asks the device's
 * recording rule before the shell opens (requireRecording), a terminal that
 * must be recorded and can't be doesn't open, and every byte that enters
 * and leaves the widget goes to the session's tap.
 */
import type { TerminalConnect, TerminalConnection, TerminalSession } from '#lib/remote/terminal/terminal.ts';
import { tf } from '#lib/i18n/i18n.svelte.ts';
import type { RDProtocol } from '../client/protocol.ts';
import type { TerminalResponse } from '../client/generated/protos.ts';
import { recordedConnect } from '../recording/connect.ts';
import type { RDTerminalConnection } from './terminal-connection.ts';

/** Why the device did not let the session in, as the panel words it */
export type TerminalRefusal =
	/** The device asks for its password (policy, or a server without the shell check) */
	| { kind: 'password'; wrong: boolean }
	/** The device refused with its own words */
	| { kind: 'refused'; message: string };

export interface TerminalConnectOptions {
	deviceId: string;
	serverPubKey?: string;
	myName?: string;
	proto?: RDProtocol;
	connection?: unknown;
	/** The device password the person typed, '' to let the server vouch */
	password?: () => string;
	/** The device refused the login */
	onRefused?: (why: TerminalRefusal) => void;
	/** The terminal opened (the device's own words, often empty) */
	onOpened?: (message: string) => void;
	/** Made for each connection; tests replace it */
	makeConnection?: (opts: ConstructorParameters<typeof RDTerminalConnection>[0]) => RDTerminalConnection;
}

const PASSWORD_ASKED = ['empty password'];
const PASSWORD_WRONG = ['wrong password', 'password is wrong'];

/** What a login error means for the panel */
export function refusalOf(error: string): TerminalRefusal {
	const lower = error.trim().toLowerCase();
	if (PASSWORD_ASKED.includes(lower)) return { kind: 'password', wrong: false };
	if (PASSWORD_WRONG.some((w) => lower.includes(w))) return { kind: 'password', wrong: true };
	return { kind: 'refused', message: error.trim() };
}

const encoder = new TextEncoder();

/** The terminal over the RustDesk protocol, without recording */
export function rustdeskTerminal(opts: TerminalConnectOptions): TerminalConnect {
	return async (session: TerminalSession): Promise<TerminalConnection> => {
		// The protocol code loads with the first terminal, as the viewer's other clients do
		let make = opts.makeConnection;
		if (!make) {
			const { RDTerminalConnection } = await import('./terminal-connection.ts');
			make = (o) => new RDTerminalConnection(o);
		}
		const conn = make({
			deviceId: opts.deviceId,
			serverPubKey: opts.serverPubKey,
			myName: opts.myName,
			proto: opts.proto,
			connection: opts.connection
		});
		let ended = false;
		const end = () => {
			if (ended) return;
			ended = true;
			conn.disconnect();
		};

		conn.on('terminal_response', (resp: TerminalResponse) => {
			if (resp.opened) {
				if (resp.opened.success === false) {
					const message =
						resp.opened.message || tf('headless.terminal_not_opened', 'The device did not open a terminal.');
					session.writeln(`\x1b[31m${message}\x1b[0m`);
					session.status('error', message);
					end();
					return;
				}
				session.status('open');
				opts.onOpened?.(resp.opened.message || '');
			} else if (resp.data) {
				const data = resp.data;
				void (async () => {
					try {
						const bytes = data.compressed
							? await (await import('../client/compress.ts')).RDCompress.decompressZstd(data.data)
							: data.data;
						if (!bytes?.length) return;
						session.write(bytes);
					} catch (err) {
						console.warn('[Terminal] unreadable output:', err);
					}
				})();
			} else if (resp.closed) {
				const code = resp.closed.exitCode ?? 0;
				const words = tf('headless.terminal_exited', 'The shell ended (exit code {code}).', { code });
				session.writeln(`\r\n\x1b[33m${words}\x1b[0m`);
				session.status('closed', words);
				end();
			} else if (resp.error) {
				const message = resp.error.message || tf('cdap.terminal_error', 'Terminal connection failed');
				session.writeln(`\r\n\x1b[31m${message}\x1b[0m`);
				session.status('error', message);
				end();
			}
		});
		conn.on('disconnected', () => {
			if (ended) return;
			session.status('closed');
			end();
		});

		session.writeln(`\x1b[33m${tf('cdap.terminal_connecting', 'Connecting to device...')}\x1b[0m`);
		try {
			await conn.connect(opts.password?.() ?? '');
		} catch (err) {
			const why = refusalOf(err instanceof Error ? err.message : String(err));
			ended = true;
			opts.onRefused?.(why);
			throw new Error(
				why.kind === 'password'
					? tf('headless.password_asked', 'This device asks for its password for a shell.')
					: why.message,
				{ cause: err }
			);
		}
		session.clear();
		conn.open(session.rows, session.cols);
		return {
			input(data: string) {
				if (ended) return;
				conn.input(encoder.encode(data));
			},
			resize(cols: number, rows: number) {
				if (ended) return;
				conn.resize(rows, cols);
			},
			close() {
				if (ended) return;
				try {
					conn.closeTerminal();
				} catch {
					/* the connection already ended */
				}
				end();
			}
		};
	};
}

/** The viewer's terminal, recorded by the device's rule (recordedConnect) */
export function viewerTerminal(opts: TerminalConnectOptions): TerminalConnect {
	return recordedConnect(rustdeskTerminal(opts), () => ({
		kind: 'terminal',
		deviceId: opts.deviceId,
		sessionId: ''
	}));
}
