/**
 * Devices › Add computers › Server (A282): the join commands of NeoDesk
 * Headless take exactly the client's flags, quoted for a POSIX shell.
 */
import { describe, expect, test } from 'vitest';
import {
	enrollCommand,
	joinCommand,
	shellQuote,
	validShellUser
} from '../../../src/lib/devices-area/add/headless-command.ts';

describe('the commands of a server without a desktop', () => {
	test('join with an invite link, the shell user only when given', () => {
		expect(joinCommand('https://sup.example.com/join/ABCD2345')).toBe(
			'sudo neodesk --join https://sup.example.com/join/ABCD2345'
		);
		expect(joinCommand(' https://sup.example.com/join/ABCD2345 ', ' ops ')).toBe(
			'sudo neodesk --join https://sup.example.com/join/ABCD2345 --shell-user ops'
		);
		expect(joinCommand('https://x/join/A', 'LAB\\admin')).toBe(
			"sudo neodesk --join https://x/join/A --shell-user 'LAB\\admin'"
		);
	});

	test('enroll with a token: server, key, api, token, folder, then the user', () => {
		const v = {
			idServer: 'sup.example.com:21116',
			key: 'abc+/=',
			api: 'https://sup.example.com',
			token: 'tok_123',
			group: 0
		};
		expect(enrollCommand(v)).toBe(
			'sudo neodesk --enroll --server sup.example.com:21116 --key abc+/= --api https://sup.example.com --token tok_123'
		);
		expect(enrollCommand({ ...v, api: '', token: '', group: 12 }, 'ops')).toBe(
			"sudo neodesk --enroll --server sup.example.com:21116 --key abc+/= --token '<token>' --group 12 --shell-user ops"
		);
	});

	test('quotes what the shell would read differently', () => {
		expect(shellQuote('plain-1.2')).toBe('plain-1.2');
		expect(shellQuote("it's")).toBe("'it'\\''s'");
		expect(shellQuote('a b')).toBe("'a b'");
	});

	test('account names follow the server and the client', () => {
		for (const ok of ['ops', 'deploy-1', 'LAB\\admin', 'anna@corp', '_x'])
			expect(validShellUser(ok), ok).toBe(true);
		for (const bad of ['', '-x', 'a b', 'a;b', 'x'.repeat(65)]) expect(validShellUser(bad), bad).toBe(false);
	});
});
