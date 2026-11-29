/**
 * A terminal session with a NeoDesk device: the RustDesk protocol's
 * connection type TERMINAL, through the console's bridge and the relay.
 *
 * It is the file transfer connection (file-connection.ts: rendezvous, relay,
 * the device's signed ID, encryption, the login) with a terminal login and
 * the terminal messages: OpenTerminal, TerminalData both ways,
 * ResizeTerminal and CloseTerminal out, TerminalOpened, TerminalData,
 * TerminalClosed and TerminalError in. A device without a desktop lets a
 * login without a password in when the server vouches for the account
 * (the caller secret of the relay session goes with the login); otherwise
 * it asks for the device password ("Empty Password").
 */
import { RDFileConnection } from '../client/file-connection.ts';
import type { Message, MessageInit, TerminalResponse } from '../client/generated/protos.ts';

/** The one terminal of a session */
export const TERMINAL_ID = 1;

export class RDTerminalConnection extends RDFileConnection {
	/** The device's persistent terminal service, to come back to after a reconnect */
	serviceId = '';

	override _connType(): number {
		return this.proto.enums.ConnType.values.TERMINAL;
	}

	override _loginRequest(hash: Uint8Array): MessageInit {
		return this.proto.buildTerminalLoginRequest(hash, {
			username: this.deviceId,
			myId: 'neodesk-web-terminal-' + this._myId,
			myName: this.opts.myName || 'NeoDesk Web',
			serviceId: this.serviceId,
			callerSecret: this._callerSecret
		});
	}

	override _handleOther(msg: Message): boolean {
		if (!msg.terminalResponse) return false;
		const resp: TerminalResponse = msg.terminalResponse;
		if (resp.opened?.serviceId) this.serviceId = resp.opened.serviceId;
		this._emit('terminal_response', resp);
		return true;
	}

	open(rows: number, cols: number): void {
		this.sendMessage({ terminalAction: { open: { terminalId: TERMINAL_ID, rows, cols } } });
	}

	input(data: Uint8Array): void {
		this.sendMessage({ terminalAction: { data: { terminalId: TERMINAL_ID, data, compressed: false } } });
	}

	resize(rows: number, cols: number): void {
		this.sendMessage({ terminalAction: { resize: { terminalId: TERMINAL_ID, rows, cols } } });
	}

	closeTerminal(): void {
		this.sendMessage({ terminalAction: { close: { terminalId: TERMINAL_ID } } });
	}
}
