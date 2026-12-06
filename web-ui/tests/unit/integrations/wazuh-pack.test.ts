import { afterEach, describe, expect, test, vi } from 'vitest';
import type { PackStatus } from '#lib/api/wazuh.ts';
import { packView, watchPack } from '#lib/integrations/wazuh/pack.ts';

const installed = {
	version: 12,
	files: [],
	partial: [],
	missing_lists: [],
	installed_at: 1,
	installed_by: 'admin'
};
const partial = { ...installed, partial: ['correlation.xml'], missing_lists: ['neodesk-work-hours'] };
const restart = {
	operation: 'install',
	loaded: 'waiting',
	command: 'systemctl restart wazuh-manager'
} as const;

function status(
	changes: Partial<PackStatus> = {},
	result?: NonNullable<PackStatus['run']>['result']
): PackStatus {
	return {
		shipped: { version: 12, files: [] },
		installed: null,
		run: result
			? {
					id: 'one',
					operation: 'install',
					result,
					stage: 'record',
					stages: [],
					restored: false,
					to_restore: [],
					error: ''
				}
			: null,
		running: false,
		cluster: false,
		interrupted: false,
		reload: 'reload',
		restart: null,
		update_available: false,
		...changes
	};
}

describe('Wazuh pack state', () => {
	test.each([
		['never installed', status(), 'not_installed', 'install'],
		['installed', status({ installed }, 'installed'), 'installed', 'remove'],
		['unchanged', status({ installed }, 'unchanged'), 'unchanged', 'remove'],
		['update', status({ installed, update_available: true }, 'installed'), 'update_available', 'update'],
		['partial', status({ installed: partial }, 'partial'), 'partial', 'install_again'],
		[
			'partial with newer pack',
			status({ installed: partial, update_available: true }),
			'partial',
			'install_again'
		],
		[
			'restart after a partial install',
			status({ installed: partial, restart }, 'restart_needed'),
			'restart',
			null
		],
		[
			'restart check unavailable',
			status({ restart: { ...restart, loaded: 'unknown' } }, 'restart_needed'),
			'restart',
			null
		],
		[
			'restart after removal',
			status({ restart: { ...restart, operation: 'uninstall' } }, 'restart_needed'),
			'restart',
			null
		],
		[
			'restart loaded a partial pack',
			status({ installed: partial, restart: { ...restart, loaded: 'loaded' } }, 'restart_needed'),
			'partial',
			'install_again'
		],
		[
			'restart loaded a full pack',
			status({ installed, restart: { ...restart, loaded: 'loaded' } }, 'restart_needed'),
			'installed',
			'remove'
		],
		[
			'restart loaded removal',
			status({ restart: { ...restart, operation: 'uninstall', loaded: 'loaded' } }, 'restart_needed'),
			'removed',
			'install'
		],
		['removed', status({}, 'removed'), 'removed', 'install'],
		['running', status({ running: true, installed: partial, cluster: true, restart }), 'running', null],
		['interrupted', status({ interrupted: true, installed: partial }, 'failed'), 'restore', null],
		['cluster from test', status({ cluster: true }), 'cluster', 'docs'],
		['cluster from run', status({}, 'cluster'), 'cluster', 'docs'],
		['refused', status({}, 'refused'), 'refused', 'install'],
		['failed without pending restore', status({ installed }, 'failed'), 'failed', 'remove']
	] as const)('%s', (_, input, state, action) => {
		expect(packView(input)).toMatchObject({ state, action });
	});

	test('recreates the exact declarations from the server’s list names', () => {
		expect(packView(status({ installed: partial })).listLines).toBe(
			'<list>etc/lists/neodesk-work-hours</list>'
		);
	});
});

describe('Wazuh pack status polling', () => {
	afterEach(() => vi.useRealTimers());

	test('observes a run started elsewhere and stops polling after closing', async () => {
		vi.useFakeTimers();
		const read = vi
			.fn()
			.mockResolvedValueOnce(status())
			.mockResolvedValueOnce(status({ running: true }))
			.mockResolvedValueOnce(status({ installed }, 'installed'));
		const update = vi.fn();
		const poll = watchPack(read, update, vi.fn());

		await vi.advanceTimersByTimeAsync(0);
		expect(update).toHaveBeenLastCalledWith(expect.objectContaining({ running: false }));
		await vi.advanceTimersByTimeAsync(10_000);
		expect(update).toHaveBeenLastCalledWith(expect.objectContaining({ running: true }));
		await vi.advanceTimersByTimeAsync(2_000);
		expect(update).toHaveBeenLastCalledWith(expect.objectContaining({ installed }));
		poll.stop();
		await vi.advanceTimersByTimeAsync(60_000);
		expect(read).toHaveBeenCalledTimes(3);
	});

	test('aborts the outstanding status request and discards a late result on close', async () => {
		vi.useFakeTimers();
		let resolve!: (value: PackStatus) => void;
		const read = vi.fn((_signal: AbortSignal) => new Promise<PackStatus>((done) => (resolve = done)));
		const update = vi.fn();
		const poll = watchPack(read, update, vi.fn());
		poll.stop();
		expect(read.mock.calls[0]?.[0].aborted).toBe(true);
		resolve(status());
		await vi.advanceTimersByTimeAsync(60_000);
		expect(update).not.toHaveBeenCalled();
		expect(read).toHaveBeenCalledTimes(1);
	});

	test('checks for restart completion without overlapping requests', async () => {
		vi.useFakeTimers();
		let resolve!: (value: PackStatus) => void;
		const loaded = status({ restart: { ...restart, loaded: 'loaded' } });
		const read = vi
			.fn()
			.mockResolvedValueOnce(status({ restart }))
			.mockImplementationOnce(() => new Promise<PackStatus>((done) => (resolve = done)));
		const update = vi.fn();
		const poll = watchPack(read, update, vi.fn());
		await vi.advanceTimersByTimeAsync(15_000);
		expect(read).toHaveBeenCalledTimes(2);
		await vi.advanceTimersByTimeAsync(60_000);
		expect(read).toHaveBeenCalledTimes(2);
		resolve(loaded);
		await vi.advanceTimersByTimeAsync(0);
		expect(update).toHaveBeenLastCalledWith(loaded);
		poll.stop();
	});
});
