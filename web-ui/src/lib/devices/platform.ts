/**
 * A device's system from what its client reports: the mark it gets
 * (/img/os-icons.svg) and its name with the main version.
 */

export type OsId = 'windows' | 'apple' | 'android' | 'chrome' | 'linux' | '';

/** Mark in /img/os-icons.svg for a platform string */
export function platformId(platform: string | null | undefined): OsId {
	if (!platform) return '';
	const p = String(platform).toLowerCase();
	const rules: [OsId, RegExp][] = [
		['windows', /windows|win32|win64|^win\b/],
		['apple', /mac ?os|macintosh|darwin|\bmac\b|\bios\b|iphone|ipad|apple/],
		['android', /android/],
		['chrome', /chrome ?os|chromeos/],
		[
			'linux',
			/linux|ubuntu|debian|raspberry|raspbian|fedora|centos|red ?hat|rhel|\barch\b|manjaro|alpine|mint|suse|kali|bsd/
		]
	];
	return rules.find(([, re]) => re.test(p))?.[0] ?? '';
}

/**
 * The system and its main version from what the client reports:
 * "windows / Windows 11 Pro - 11 (26200)" → "Windows 11",
 * "windows / Windows Server 2025 Standard Evaluation - 11 (26100)" → "Windows Server 2025",
 * "ubuntu / Linux 24.04 Ubuntu" → "Ubuntu 24.04", "cachyos / Linux rolling CachyOS Linux" →
 * "CachyOS Linux", "macos / macOS 14.5 Sonoma" → "macOS 14". Text it can't read stays as it is.
 */
export function shortPlatform(platform: string | null | undefined): string {
	const full = String(platform ?? '').trim();
	// "<distribution id> / <long name> - <build>" (NeoDesk Desktop): the long name
	const slash = full.indexOf(' / ');
	let s = slash >= 0 ? full.slice(slash + 3).trim() || full.slice(0, slash).trim() : full;
	s = s.replace(/\s+-\s+.*$/, '').trim();
	if (!s) return full;

	// Linux: "Linux <VERSION_ID> <NAME>"; the version id is already the release
	// ("Linux 6.6 (Raspberry Pi)" has a note in brackets there, no name)
	const linux = /^Linux\s+(\S+)\s+([^(\s].*)$/i.exec(s);
	if (linux) {
		const [, version = '', rest = ''] = linux;
		const name = rest.replace(/\s+GNU\/Linux$/i, '').trim();
		return /^\d/.test(version) ? `${name} ${version}` : name;
	}

	const win = /^(Windows(?:\s+Server)?)\s+(\d+)\b/i.exec(s);
	if (win) return `${win[1] ?? ''} ${win[2] ?? ''}`;

	// Name, then the first version: major only (macOS 10.x keeps its minor)
	const m = /^(.*?[A-Za-z].*?)\s+v?(\d+)((?:\.\d+)*)\b/.exec(s);
	if (!m) return s;
	const [, name = '', major = '', rest = ''] = m;
	if (platformId(name) === 'linux') return `${name} ${major}${rest}`;
	const minor = /^mac ?os/i.test(name) && major === '10' ? (/^\.\d+/.exec(rest)?.[0] ?? '') : '';
	return `${name} ${major}${minor}`;
}
