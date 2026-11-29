/**
 * The commands of Devices › Add computers › Server (A282): install NeoDesk
 * Headless on a Linux server without a desktop and join it, with an invite
 * link or a rollout token. The client takes exactly these flags
 * (neodesk-client src/headless.rs):
 *
 *   sudo neodesk --join "<link>" [--shell-user <account>] [--allow-root-shell]
 *   sudo neodesk --enroll --server <host[:port]> --key <key> --token <token>
 *                [--api <url>] [--group <folder>] [--shell-user <account>]
 *
 * Tested in tests/unit/devices-area/headless-command.test.ts.
 */

/** An account name the client takes: the server's rule (api/shell.go) */
export function validShellUser(name: string): boolean {
	return /^[A-Za-z0-9_][A-Za-z0-9_.@$\\-]{0,63}$/.test(name);
}

/** A value for a POSIX shell: as it is when it is plain, else in single quotes */
export function shellQuote(value: string): string {
	if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(value)) return value;
	return `'${value.replaceAll("'", `'\\''`)}'`;
}

function shellFlags(user: string): string[] {
	const name = user.trim();
	if (!name) return [];
	const flags = ['--shell-user', shellQuote(name)];
	return flags;
}

/** The join with an invite link; without an account the shell runs as the one that ran sudo */
export function joinCommand(link: string, user = ''): string {
	return ['sudo', 'neodesk', '--join', shellQuote(link.trim()), ...shellFlags(user)].join(' ');
}

export interface EnrollValues {
	idServer: string;
	key: string;
	api: string;
	token: string;
	/** A folder id; 0 for none */
	group: number;
}

/** The join with an enrollment or rollout token, for many servers at once */
export function enrollCommand(v: EnrollValues, user = ''): string {
	const parts = [
		'sudo',
		'neodesk',
		'--enroll',
		'--server',
		shellQuote(v.idServer.trim()),
		'--key',
		shellQuote(v.key.trim())
	];
	if (v.api.trim()) parts.push('--api', shellQuote(v.api.trim()));
	parts.push('--token', shellQuote(v.token.trim() || '<token>'));
	if (v.group > 0) parts.push('--group', String(v.group));
	return [...parts, ...shellFlags(user)].join(' ');
}

/** The install commands of the three packages, by system family */
export const INSTALL_COMMANDS: readonly { system: string; label: string; command: string }[] = [
	{
		system: 'headless.install_debian',
		label: 'Debian, Ubuntu',
		command: 'sudo apt install ./neodesk-headless_*_amd64.deb'
	},
	{
		system: 'headless.install_rhel',
		label: 'RHEL, Fedora, Rocky Linux, AlmaLinux',
		command: 'sudo dnf install ./neodesk-headless-*.x86_64.rpm'
	},
	{
		system: 'headless.install_other',
		label: 'Other Linux: the portable package',
		command: 'tar xzf neodesk-headless-*-linux-x86_64.tar.gz && sudo ./neodesk-headless-*/install.sh'
	}
];

/** Where the packages are */
export const RELEASES_URL = 'https://github.com/neodeskapp/neodesk-client/releases';
