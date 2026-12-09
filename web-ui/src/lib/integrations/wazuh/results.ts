import type {
	Connection,
	EventStatus,
	EventTarget,
	Loopback,
	SetupStep,
	TestResult
} from '#lib/api/wazuh.ts';

export const stageTone = { ok: 'good', failed: 'danger', warning: 'warning', skipped: 'neutral' } as const;

export const stageLabel: Record<string, string> = {
	'api.reachable': 'wazuh.stage_api_address',
	'api.tls': 'wazuh.stage_api_tls',
	'api.login': 'wazuh.stage_api_login',
	'api.version': 'wazuh.version',
	'api.permission': 'wazuh.stage_api_permission',
	'api.role_scope': 'wazuh.stage_api_role_scope',
	'indexer.reachable': 'wazuh.stage_indexer_address',
	'indexer.tls': 'wazuh.stage_indexer_tls',
	'indexer.login': 'wazuh.stage_indexer_login',
	'indexer.health': 'wazuh.stage_indexer_health',
	'indexer.index': 'wazuh.stage_indexer_index'
};

export const testState = (connection: Connection) =>
	!connection.last_test_at ? 'untested' : connection.last_test_ok ? 'ok' : 'failed';

export function testDetails(result: TestResult) {
	return {
		stages: result.stages.map((stage) => ({
			...stage,
			label: stageLabel[stage.id] ?? stage.id,
			tone: stageTone[stage.state]
		})),
		warnings: result.stages.filter((stage) => stage.state === 'warning'),
		permissions: result.missing_permissions,
		unreadableIndices: result.unreadable_indices,
		hiddenCount: result.hidden_values.length
	};
}

export const loopbackTone = {
	pending: 'waiting',
	not_checked: 'neutral',
	not_sent: 'danger',
	indexer_unreadable: 'danger',
	not_found: 'warning',
	found: 'good'
} as const;

export function eventState(target: EventStatus): string {
	if (target.state === 'disabled') return 'auditforward.state_off';
	if (target.state === 'unsupported' || target.state === 'unavailable') return 'wazuh.events_unavailable';
	if (target.last_loopback) return `wazuh.loopback_${target.last_loopback.state}`;
	return target.state === 'checking_version' ? 'wazuh.checking_version' : 'auditforward.state_delivering';
}

/**
 * The notice above the event settings when events can't be sent: the
 * console's sentence, and for a target that is unavailable for a reason of
 * the server's own (such as a WAZUH_FILE_GID it can't use) that reason in
 * the server's English, so an admin sees what to change.
 */
export function eventsNotice(target: EventStatus, orphaned: boolean): { key: string; reason: string } | null {
	if (target.state === 'unsupported') return { key: 'wazuh.mode_api_hint', reason: '' };
	if (target.state !== 'unavailable') return null;
	if (orphaned) return { key: 'wazuh.orphaned', reason: '' };
	if (target.mode === 'api') return { key: 'wazuh.event_budget_unavailable', reason: '' };
	return { key: 'wazuh.events_unavailable', reason: target.reason.trim() };
}

/** What NeoDesk reads from each index pattern of the indexer role, by pattern (v4IndexPatterns in v4.go) */
export const indexPurpose: Record<string, string> = {
	'wazuh-alerts-*': 'wazuh.index_alerts',
	'wazuh-states-vulnerabilities-*': 'wazuh.index_vulnerabilities',
	'wazuh-states-inventory-*': 'wazuh.index_inventory'
};

/**
 * The console's words for the note the server says next to a permission of
 * the API role (v4.go): what Wazuh can't narrow to a group, by action, and
 * on the default group's agents, by action and resource. '' for a note the
 * console doesn't know, which then shows in the server's English.
 */
export function roleNoteKey(permission: { action: string; resource: string }): string {
	switch (permission.action) {
		case 'manager:restart':
			return 'wazuh.role_note_restart';
		case 'agent:create':
			return 'wazuh.role_note_create_agent';
		case 'group:create':
			return 'wazuh.role_note_create_group';
		case 'agent:modify_group':
			return permission.resource === 'agent:group:default' ? 'wazuh.role_note_default_group' : '';
	}
	return '';
}

const setupLabels = {
	'admin sign-in': 'wazuh.setup_admin_login',
	version: 'wazuh.version',
	policies: 'wazuh.setup_policies',
	roles: 'wazuh.setup_roles',
	users: 'wazuh.setup_users',
	policy: 'wazuh.setup_policy',
	role: 'wazuh.setup_role',
	user: 'wazuh.setup_user',
	'role mapping': 'wazuh.setup_role_mapping',
	'policies of role': 'wazuh.setup_role_policies',
	'other policies of role': 'wazuh.setup_role_other_policies',
	'role of user': 'wazuh.setup_user_role',
	'other roles of user': 'wazuh.setup_user_other_roles'
} as const;

/**
 * The console's words for what a setup step worked on. The server names a
 * kind and the object ("role neodesk-1a2b"), or a step on its own
 * ("admin sign-in"); the object's name stays as it is. label is '' for a
 * kind the console doesn't know.
 */
export function setupStepLabel(what: SetupStep['what']) {
	const named = what.match(/^(.*) (neodesk-[A-Za-z0-9._-]+)$/);
	const kind = named?.[1] ?? what;
	const label = Object.hasOwn(setupLabels, kind) ? setupLabels[kind as keyof typeof setupLabels] : '';
	return { label, name: named?.[2] ?? '' };
}

/**
 * The users, roles and the rest the setup made in Wazuh, by name, with the
 * side they are on. pending marks one the setup was about to make when it
 * stopped: it may exist in Wazuh, so an admin can look for it.
 */
export function createdSetupObjects({ api, indexer }: Connection['setup_objects']) {
	return [
		...(api?.policies ?? []).map((object) => ({ object, label: 'wazuh.setup_policy', target: 'api' })),
		{ object: api?.role, label: 'wazuh.setup_role', target: 'api' },
		{ object: api?.user, label: 'wazuh.setup_user', target: 'api' },
		{ object: indexer?.role, label: 'wazuh.setup_role', target: 'indexer' },
		{ object: indexer?.user, label: 'wazuh.setup_user', target: 'indexer' },
		{ object: indexer?.mapping, label: 'wazuh.setup_role_mapping', target: 'indexer' }
	].flatMap(({ object, label, target }) =>
		object ? [{ name: object.name, label, target, pending: !!object.pending }] : []
	);
}

/**
 * The arrival check's result in the console's words, from its state, the
 * event target's mode and whether the indexer has other NeoDesk alerts:
 * the keys of the sentences to show, in order.
 */
export function loopbackDetail(target: EventStatus): string[] {
	const result = target.last_loopback;
	switch (result?.state) {
		case 'found':
			return ['wazuh.loopback_detail_found'];
		case 'not_checked':
			return ['wazuh.loopback_detail_not_checked'];
		case 'not_sent':
			return ['wazuh.loopback_detail_not_sent'];
		case 'indexer_unreadable':
			return ['wazuh.loopback_detail_indexer_unreadable'];
		case 'not_found':
			return [
				`wazuh.loopback_detail_${target.mode}`,
				'wazuh.loopback_detail_threshold',
				...(result.recent_neodesk_alerts === true
					? ['wazuh.loopback_detail_recent_alerts']
					: result.recent_neodesk_alerts === false
						? ['wazuh.loopback_detail_no_recent_alerts']
						: [])
			];
		default:
			return [];
	}
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
	return new Promise((resolve, reject) => {
		signal.throwIfAborted();
		const stop = () => {
			clearTimeout(timer);
			reject(signal.reason);
		};
		const timer = setTimeout(() => {
			signal.removeEventListener('abort', stop);
			resolve();
		}, ms);
		signal.addEventListener('abort', stop, { once: true });
	});
}

/** A saved settings change can clear a pending check on the server. */
export async function pollLoopback(
	initial: Loopback | null,
	read: (signal: AbortSignal) => Promise<EventTarget>,
	update: (target: EventTarget) => void,
	signal: AbortSignal,
	interval = 2000,
	maxWait = 180_000
) {
	if (initial?.state !== 'pending') return initial;
	const deadline = new AbortController();
	const timer = setTimeout(() => deadline.abort(), maxWait);
	const reading = AbortSignal.any([signal, deadline.signal]);
	let state: Loopback | null = initial;
	try {
		while (state?.state === 'pending') {
			await delay(interval, reading);
			const target = await read(reading);
			reading.throwIfAborted();
			update(target);
			state = target.last_loopback;
		}
	} catch (error) {
		if (!deadline.signal.aborted || signal.aborted) throw error;
	} finally {
		clearTimeout(timer);
	}
	return state;
}

/** The reason the server gives a delivery it skipped on purpose (console/wazuh eventEncodeError) */
export const FROM_WAZUH_SKIP = 'events received from Wazuh are skipped';
