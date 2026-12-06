import type { PackStatus } from '#lib/api/wazuh.ts';

export const packSectionID = 'wazuh-pack';

export const packStageIds = [
	'start',
	'version',
	'read',
	'declare',
	'baseline',
	'snapshot',
	'upload',
	'remove',
	'read_back',
	'validate',
	'warnings',
	'logtest',
	'load',
	'restore',
	'record',
	'recover'
] as const;

export const packTones = {
	not_installed: 'neutral',
	installed: 'good',
	update_available: 'neutral',
	unchanged: 'good',
	removed: 'good',
	partial: 'warning',
	running: 'waiting',
	restart: 'waiting',
	restore: 'danger',
	cluster: 'neutral',
	refused: 'warning',
	failed: 'danger'
} as const;

type PackState = keyof typeof packTones;
export type PackAction = 'install' | 'update' | 'install_again' | 'remove' | 'docs';

export function packView(status: PackStatus) {
	const { installed, run, restart } = status;
	const result = run?.result;
	const listLines = installed?.missing_lists.map((name) => `<list>etc/lists/${name}</list>`).join('\n') ?? '';
	const next: PackAction = !installed
		? 'install'
		: listLines
			? 'install_again'
			: status.update_available
				? 'update'
				: 'remove';
	const view = (state: PackState, action: PackAction | null) => ({ state, action, listLines });

	if (status.running) return view('running', null);
	if (status.interrupted) return view('restore', null);
	if (status.cluster || result === 'cluster') return view('cluster', 'docs');
	if (restart && restart.loaded !== 'loaded') return view('restart', null);
	if (result === 'failed' || result === 'refused') return view(result, next);
	if (listLines || installed?.partial.length) return view('partial', 'install_again');
	if (status.update_available) return view('update_available', 'update');
	if (installed) return view(result === 'unchanged' ? 'unchanged' : 'installed', 'remove');
	if (result === 'removed' || restart?.operation === 'uninstall') return view('removed', 'install');
	return view('not_installed', 'install');
}

export function packFiles(status: PackStatus, removing: boolean) {
	const shipped = status.shipped.files.filter((name) => name.endsWith('.xml'));
	const installed = (status.installed?.files ?? [])
		.filter((file) => file.kind !== 'lists')
		.map((file) => file.name);
	return [...new Set(removing ? [...installed, ...shipped] : shipped)];
}

// One request at a time. While idle, keep listening for runs started
// elsewhere. The restart status checks Wazuh itself, so read it less often.
export function watchPack(
	read: (signal: AbortSignal) => Promise<PackStatus>,
	update: (status: PackStatus) => void,
	failed: (error: unknown) => void
) {
	let controller: AbortController | undefined;
	let timer: ReturnType<typeof setTimeout>;
	let stopped = false;
	let delay = 10_000;

	async function refresh() {
		if (stopped) return;
		clearTimeout(timer);
		controller?.abort();
		const request = new AbortController();
		controller = request;
		try {
			const status = await read(request.signal);
			if (request.signal.aborted) return;
			update(status);
			delay = status.running ? 2_000 : status.restart && status.restart.loaded !== 'loaded' ? 15_000 : 10_000;
		} catch (error) {
			if (!request.signal.aborted) failed(error);
		} finally {
			if (!request.signal.aborted) timer = setTimeout(refresh, delay);
		}
	}

	void refresh();
	return {
		refresh,
		stop() {
			stopped = true;
			clearTimeout(timer);
			controller?.abort();
		}
	};
}
