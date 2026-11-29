/**
 * Files of a terminal session: the viewer's file sheet without a screen
 * session. It is what RDClient gives the sheet (fileTransfer and on), over
 * a file transfer connection of its own, which a device without a desktop
 * lets in when the server vouches for the account, or with the device
 * password the terminal session was opened with.
 */
import { RDFileConnection, type RDFileConnectionOptions } from '../client/file-connection.ts';
import { RDFileTransfer } from '../client/filetransfer.ts';
import { RDProtocol } from '../client/protocol.ts';
import type { FileAction, FileResponse } from '../client/generated/protos.ts';
import type { FileSheetClient } from '../client/file-modal.ts';

type Listener = (...args: never[]) => void;

export interface TerminalFilesOptions extends Omit<RDFileConnectionOptions, 'proto'> {
	proto?: RDProtocol;
	/** The device password of the session, '' to let the server vouch */
	password: () => string;
}

export class TerminalFiles implements FileSheetClient {
	fileTransfer: RDFileTransfer;
	private listeners = new Map<string, Listener[]>();
	private conn: RDFileConnection | null = null;
	private readonly proto: RDProtocol;

	constructor(private readonly opts: TerminalFilesOptions) {
		this.proto = opts.proto ?? new RDProtocol();
		this.fileTransfer = new RDFileTransfer({
			proto: this.proto,
			sendMessage: (msg) => {
				if (!this.conn || this.conn.state !== 'ready')
					throw new Error('File transfer session is not connected');
				this.conn.sendMessage(msg);
			},
			emit: (event, ...args) => this.emit(event, ...args),
			ensureConnected: () => this.ensureConnected(),
			isConnected: () => this.conn?.state === 'ready'
		});
		this.fileTransfer.enable();
	}

	on(event: string, fn: Listener): this {
		this.listeners.set(event, [...(this.listeners.get(event) ?? []), fn]);
		return this;
	}

	private emit(event: string, ...args: unknown[]): void {
		for (const fn of this.listeners.get(event) ?? []) {
			try {
				Reflect.apply(fn, undefined, args);
			} catch (err) {
				console.error(err);
			}
		}
	}

	private async ensureConnected(): Promise<void> {
		if (!this.proto.loaded) await this.proto.load();
		if (!this.conn) {
			const conn = new RDFileConnection({ ...this.opts, proto: this.proto });
			conn.on('file_response', (resp: FileResponse) => this.fileTransfer.handleFileResponse(resp));
			conn.on('file_action', (action: FileAction) => {
				if (action.sendConfirm) this.fileTransfer.handleSendConfirm(action.sendConfirm);
			});
			conn.on('login_error', (err: unknown) => this.emit('file_login_error', err));
			conn.on('disconnected', () => {
				if (this.conn === conn && conn.state !== 'ready') this.conn = null;
			});
			this.conn = conn;
		}
		if (this.conn.state === 'ready') return;
		try {
			await this.conn.connect(this.opts.password());
		} catch (err) {
			this.close();
			throw err;
		}
	}

	close(): void {
		const conn = this.conn;
		this.conn = null;
		conn?.disconnect();
	}
}
