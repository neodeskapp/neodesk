/**
 * The pack section says in the console's language what a run needs or
 * left out: a setup run again when the connection's Wazuh user lacks the
 * permissions of the pack's newer files, the rules Wazuh left out
 * because a rule of its own they hang on is missing, and the entries of
 * neodesk-servers that never match.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import PackSection from '../../../src/lib/integrations/wazuh/PackSection.svelte';

function run(changes: Record<string, unknown>) {
	return {
		id: 'run1',
		operation: 'install',
		state: 'done',
		stage: 'record',
		result: 'installed',
		stages: [],
		restored: false,
		to_restore: [],
		needs_setup: false,
		left_out: [],
		list_warnings: [],
		error: '',
		...changes
	};
}

function serve(r: Record<string, unknown>) {
	const status = {
		shipped: { version: 23, files: [] },
		installed: null,
		run: r,
		running: false,
		cluster: false,
		interrupted: false,
		reload: 'reload',
		restart: null,
		update_available: false
	};
	vi.stubGlobal('fetch', async () => ({
		ok: true,
		status: 200,
		redirected: false,
		headers: new Headers({ 'content-type': 'application/json' }),
		json: async () => ({ success: true, data: status }),
		text: async () => JSON.stringify({ success: true, data: status })
	}));
}

beforeEach(() => vi.useRealTimers());
afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('pack notices', () => {
	test('a refused run that needs the setup says so', async () => {
		serve(run({ result: 'refused', needs_setup: true, error: 'lacks permissions' }));
		render(PackSection, { id: 'wzc_1', disabled: false, onbusy: vi.fn() });
		expect(await screen.findByText('wazuh_pack.needs_setup')).toBeTruthy();
	});

	test('an install that left rules out names each with the rule it needs', async () => {
		serve(
			run({
				left_out: [
					{ rule_id: 117911, needs_rule_id: 2946 },
					{ rule_id: 117912, needs_rule_id: 63103 },
					{ rule_id: 117912, needs_rule_id: 63104 }
				]
			})
		);
		render(PackSection, { id: 'wzc_1', disabled: false, onbusy: vi.fn() });
		const box = await screen.findByTestId('pack-left-out');
		expect(box.textContent).toContain('wazuh_pack.left_out');
		expect(box.querySelectorAll('li')).toHaveLength(3);
	});

	test('an install over neodesk-servers entries that never match names each, and the pack is installed', async () => {
		serve(
			run({
				list_warnings: [
					{ list: 'neodesk-servers', entry: 'Mixed.Example.org', write: 'mixed.example.org' },
					{ list: 'neodesk-servers', entry: '2001:0db8:0:0:0:0:0:7', write: '2001:db8::7' }
				]
			})
		);
		render(PackSection, { id: 'wzc_1', disabled: false, onbusy: vi.fn() });
		const box = await screen.findByTestId('pack-list-warnings');
		expect(box.textContent).toContain('wazuh_pack.list_warnings');
		expect(box.querySelectorAll('li')).toHaveLength(2);
	});

	test('a run without either shows neither', async () => {
		serve(run({}));
		render(PackSection, { id: 'wzc_1', disabled: false, onbusy: vi.fn() });
		await screen.findAllByText(/wazuh_pack\./);
		expect(screen.queryByText('wazuh_pack.needs_setup')).toBeNull();
		expect(screen.queryByTestId('pack-left-out')).toBeNull();
		expect(screen.queryByTestId('pack-list-warnings')).toBeNull();
	});
});
