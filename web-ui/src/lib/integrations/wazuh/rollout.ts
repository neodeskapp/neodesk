import type { AgentAction, AgentJobState, ConnectionDetail, Rollout, RolloutInput } from '#lib/api/wazuh.ts';

/**
 * The actions that apply to a device's agent in its state on a
 * connection: install where there is none (or the last install failed,
 * or a person removed it), upgrade an outdated agent NeoDesk manages,
 * remove one NeoDesk manages, manage one someone else installed. Nothing
 * while a job waits or runs, nor on a device the rollout found can't
 * take the job.
 */
export function agentActions(s: Pick<AgentJobState, 'state' | 'rollout'>): AgentAction[] {
	// A device the rollout found unable to take the job gets no action
	// that would only be refused
	const reason = s.rollout?.state === 'not_in_scope' ? s.rollout.reason : '';
	if (reason === 'no_package' || reason === 'client_cant_install' || reason === 'fleet_restricted') return [];
	switch (s.state) {
		case 'missing':
		case 'failed':
		case 'removed':
			return ['install'];
		case 'outdated':
			return ['upgrade', 'remove'];
		case 'connected':
		case 'disconnected':
		case 'installed':
			return ['remove'];
		case 'unmanaged':
			return ['manage'];
	}
	return [];
}

/** Why the agent is as it is, as a string key and its values; null when there is nothing to say */
export function agentReason(s: AgentJobState): { key: string; params?: Record<string, string> } | null {
	if (s.rollout?.state === 'not_in_scope' && s.rollout.reason)
		return { key: `wazuh_rollout.reason_${s.rollout.reason}` };
	if (s.state === 'failed' && s.code) return { key: 'wazuh_rollout.failed_code', params: { code: s.code } };
	return null;
}

/** The rollout's form as the person changes it */
export interface RolloutForm {
	scope: Rollout['scope'];
	org: string;
	group: number;
	version: string;
	orgGroups: boolean;
	groups: string;
	removeOnDelete: boolean;
	address: string;
	port: string;
}

export function rolloutForm(r: Rollout): RolloutForm {
	return {
		scope: r.scope,
		org: r.scope_org_id,
		group: r.scope_group_id,
		version: r.version,
		orgGroups: r.org_groups,
		groups: r.groups.join(', '),
		removeOnDelete: r.remove_on_delete,
		address: r.manager_address,
		port: r.manager_port ? String(r.manager_port) : ''
	};
}

/**
 * The change the form asks for. An organization's connection rolls out
 * to its own organization only, whatever the form held; a scope's other
 * choice is sent empty.
 */
export function rolloutBody(
	form: RolloutForm,
	connection: Pick<ConnectionDetail, 'scope' | 'org_id'>
): RolloutInput {
	const orgConnection = connection.scope === 'organization';
	return {
		scope: form.scope,
		scope_org_id: form.scope === 'organization' ? (orgConnection ? (connection.org_id ?? '') : form.org) : '',
		scope_group_id: form.scope === 'group' ? Number(form.group) : 0,
		version: form.version.trim(),
		org_groups: form.orgGroups,
		groups: form.groups
			.split(',')
			.map((g) => g.trim())
			.filter(Boolean),
		remove_on_delete: form.removeOnDelete,
		manager_address: form.address.trim(),
		manager_port: form.port.trim() ? Number(form.port) : 0
	};
}
