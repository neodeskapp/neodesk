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

const setupLabels = {
	'admin sign-in': 'auth.login',
	version: 'wazuh.version',
	policies: 'wazuh.api_policies',
	roles: 'settings.oidc_role_mapping',
	users: 'wazuh.users',
	policy: 'policies.col_policy',
	role: 'users.role',
	user: 'users.page_title',
	'role mapping': 'wazuh.setup_role_mapping',
	'policies of role': 'wazuh.api_policies',
	'other policies of role': 'wazuh.api_policies',
	'role of user': 'users.role',
	'other roles of user': 'settings.oidc_role_mapping'
} as const;

// Setup targets send a kind followed by an object name, or a step label
// on its own. Object names are kept verbatim.
export function setupStepLabel(what: SetupStep['what']) {
	const named = what.match(/^(.*) (neodesk-[A-Za-z0-9._-]+)$/);
	const kind = named?.[1] ?? what;
	const label = Object.hasOwn(setupLabels, kind) ? setupLabels[kind as keyof typeof setupLabels] : '';
	return { label, name: named?.[2] ?? '' };
}

export function createdSetupObjects({ api, indexer }: Connection['setup_objects']) {
	return [
		...(api?.policies ?? []).map((object) => ({ object, label: 'policies.col_policy', target: 'api' })),
		{ object: api?.role, label: 'users.role', target: 'api' },
		{ object: api?.user, label: 'users.page_title', target: 'api' },
		{ object: indexer?.role, label: 'users.role', target: 'indexer' },
		{ object: indexer?.user, label: 'users.page_title', target: 'indexer' },
		{ object: indexer?.mapping, label: 'wazuh.setup_role_mapping', target: 'indexer' }
	].filter(({ object }) => object && !object.pending);
}

export function loopbackDetail(target: EventStatus): string {
	switch (target.last_loopback?.state) {
		case 'found':
			return 'wazuh.loopback_detail_found';
		case 'not_checked':
			return 'wazuh.loopback_detail_not_checked';
		case 'not_found':
			return `wazuh.loopback_detail_${target.mode}`;
		default:
			return '';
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
