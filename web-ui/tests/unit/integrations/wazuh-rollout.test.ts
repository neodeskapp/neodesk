import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { rolloutStates, type AgentJobState, type Rollout } from '#lib/api/wazuh.ts';
import { agentActions, agentReason, rolloutBody, rolloutForm } from '#lib/integrations/wazuh/rollout.ts';

const server = path.resolve(__dirname, '../../../../neodesk-server');
const goSource = (file: string) => fs.readFileSync(path.join(server, file), 'utf8');
const en = JSON.parse(fs.readFileSync(path.join(server, 'console/static/files/lang/en.json'), 'utf8'));
const words = en.wazuh_rollout as Record<string, string>;

function job(over: Partial<AgentJobState> = {}): AgentJobState {
	return {
		connection_id: 'wzc_a',
		connection_name: 'Wazuh',
		state: 'missing',
		code: '',
		message: '',
		agent_id: '',
		version: '',
		requested_by: '',
		requested_at: 0,
		updated_at: 0,
		rollout: null,
		upgrade: null,
		...over
	};
}

describe('the actions on a device agent', () => {
	it('offer each action only in the states it applies to', () => {
		expect(agentActions(job({ state: 'missing' }))).toEqual(['install']);
		expect(agentActions(job({ state: 'failed' }))).toEqual(['install']);
		expect(agentActions(job({ state: 'removed' }))).toEqual(['install']);
		expect(agentActions(job({ state: 'outdated' }))).toEqual(['upgrade', 'remove']);
		expect(agentActions(job({ state: 'connected' }))).toEqual(['remove']);
		expect(agentActions(job({ state: 'unmanaged' }))).toEqual(['manage']);
		// Nothing while a job waits or runs
		for (const state of ['installing', 'removing']) expect(agentActions(job({ state }))).toEqual([]);
		// Nothing the rollout knows would be refused
		const out = (reason: string) => ({
			state: 'not_in_scope',
			reason,
			attempts: 0,
			next_try_at: 0,
			updated_at: 0
		});
		for (const reason of ['client_cant_install', 'no_package', 'fleet_restricted'])
			expect(agentActions(job({ state: 'missing', rollout: out(reason) })), reason).toEqual([]);
		expect(agentActions(job({ state: 'removed', rollout: out('removed') }))).toEqual(['install']);
	});

	it('say why: not in the rollout by its reason, a failure by its code', () => {
		expect(
			agentReason(
				job({
					rollout: {
						state: 'not_in_scope',
						reason: 'client_cant_install',
						attempts: 0,
						next_try_at: 0,
						updated_at: 0
					}
				})
			)
		).toEqual({
			key: 'wazuh_rollout.reason_client_cant_install'
		});
		expect(agentReason(job({ state: 'failed', code: 'hash_mismatch' }))).toEqual({
			key: 'wazuh_rollout.failed_code',
			params: { code: 'hash_mismatch' }
		});
		expect(agentReason(job({ state: 'connected' }))).toBeNull();
	});
});

describe('the rollout form', () => {
	const saved: Rollout = {
		connection_id: 'wzc_a',
		state: 'running',
		scope: 'group',
		scope_org_id: '',
		scope_group_id: 7,
		version: '',
		org_groups: true,
		groups: ['servers', 'linux'],
		remove_on_delete: false,
		manager_address: '',
		manager_port: 0,
		run_as: 'admin',
		started_at: 0,
		last_run_at: 0,
		last_error: '',
		stop: null,
		counts: {},
		updated_by: 'admin',
		updated_at: 0
	};

	it('sends back what was saved unchanged', () => {
		expect(rolloutBody(rolloutForm(saved), { scope: 'server', org_id: '' })).toEqual({
			scope: 'group',
			scope_org_id: '',
			scope_group_id: 7,
			version: '',
			org_groups: true,
			groups: ['servers', 'linux'],
			remove_on_delete: false,
			manager_address: '',
			manager_port: 0
		});
	});

	it('trims, splits the groups and sends the other scope choice empty', () => {
		const form = {
			...rolloutForm(saved),
			scope: 'organization' as const,
			org: 'acme',
			groups: ' a , ,b ',
			version: ' 4.10.5 ',
			port: '1515'
		};
		const body = rolloutBody(form, { scope: 'server', org_id: '' });
		expect(body).toMatchObject({
			scope_org_id: 'acme',
			scope_group_id: 0,
			groups: ['a', 'b'],
			version: '4.10.5',
			manager_port: 1515
		});
	});

	it("keeps an organization's connection to its own organization", () => {
		const form = { ...rolloutForm(saved), scope: 'organization' as const, org: 'other' };
		expect(rolloutBody(form, { scope: 'organization', org_id: 'acme' }).scope_org_id).toBe('acme');
	});
});

describe('the words follow the server', () => {
	it('every state of a rollout and of a device agent has its label', () => {
		for (const state of [...rolloutStates, 'removed']) expect(words[`state_${state}`], state).toBeTruthy();
		// The server's list is the console's
		const goStates =
			goSource('console/wazuh/rollout.go').match(/var RolloutStates = \[\]string\{([^}]*)\}/)?.[1] ?? '';
		expect(goStates.split(',').length).toBe(rolloutStates.length);
	});

	it('every reason a device is not in scope has its sentence', () => {
		const reasons = [...goSource('console/wazuh/rollout.go').matchAll(/\tReason\w+ = "(\w+)"/g)].map(
			(m) => m[1]
		);
		expect(reasons.length).toBeGreaterThan(2);
		for (const reason of [...reasons, 'removed']) expect(words[`reason_${reason}`], reason).toBeTruthy();
	});

	it('every reason a run queued nothing has its sentence', () => {
		const run = goSource('console/wazuh/rollout_run.go');
		const codes = [...run.matchAll(/return fail\("(\w+)"\)/g)].map((m) => m[1]);
		expect(codes.length).toBeGreaterThan(3);
		for (const code of codes) expect(words[`error_${code}`], code).toBeTruthy();
	});

	it('every upgrade state and job of a plan has its words', () => {
		for (const state of ['queued', 'running', 'updated', 'failed', 'timeout'])
			expect(words[`upgrade_${state}`], state).toContain('{version}');
		for (const action of ['ensure', 'upgrade', 'upgrade_job'])
			expect(words[`job_${action}`], action).toBeTruthy();
	});
});
