import * as v from 'valibot';
import { ApiError, api, TimeMsOr0, wrapped, type RequestOptions } from './client.ts';
import { Delivery } from './forwarding.ts';
import { deviceAlerts } from './wazuh-alerts.ts';
import { deviceState, stateSyncs } from './wazuh-state.ts';

const base = '/api/integrations/wazuh';
const connections = `${base}/connections`;
const connectionPath = (id: string) => `${connections}/${encodeURIComponent(id)}`;
const eventsPath = (id: string) => `${connectionPath(id)}/events`;
const text = v.string();
const flag = v.boolean();
const texts = v.array(text);
const scope = v.picklist(['server', 'organization']);
export const eventModes = ['file', 'api', 'syslog'] as const;
export type EventMode = (typeof eventModes)[number];
const nullableList = <S extends v.GenericSchema>(item: S) =>
	v.pipe(
		v.nullable(v.array(item)),
		v.transform((items) => items ?? [])
	);

const loopback = v.object({
	state: v.picklist(['pending', 'not_checked', 'not_sent', 'indexer_unreadable', 'not_found', 'found']),
	stage: v.picklist(['queued', 'delivery', 'indexer_login', 'indexer', 'pipeline', 'complete']),
	message: text,
	delay_seconds: v.number(),
	/** After a test event that didn't arrive: whether the indexer has other NeoDesk alerts of the last hour; null when unknown */
	recent_neodesk_alerts: v.optional(v.nullable(flag), null)
});
export type Loopback = v.InferOutput<typeof loopback>;

const eventStatus = v.object({
	enabled: flag,
	mode: v.picklist(eventModes),
	state: v.picklist(['disabled', 'ready', 'checking_version', 'unsupported', 'unavailable']),
	reason: text,
	last_loopback: v.nullable(loopback)
});
export type EventStatus = v.InferOutput<typeof eventStatus>;

const packOperation = v.picklist(['install', 'uninstall']);
const packStage = v.object({
	id: text,
	subject: v.optional(text),
	state: v.picklist(['ok', 'failed', 'warning', 'skipped', 'waiting']),
	message: text
});
const packRun = v.object({
	id: text,
	operation: packOperation,
	stage: text,
	result: v.picklist([
		'',
		'installed',
		'partial',
		'unchanged',
		'restart_needed',
		'removed',
		'refused',
		'cluster',
		'failed'
	]),
	stages: v.array(packStage),
	restored: flag,
	to_restore: texts,
	error: text
});
const packStatus = v.object({
	shipped: v.object({ version: v.number(), files: texts }),
	installed: v.nullable(
		v.object({
			version: v.number(),
			files: v.array(v.object({ name: text, kind: text })),
			partial: texts,
			missing_lists: texts,
			installed_at: TimeMsOr0,
			installed_by: text
		})
	),
	run: v.nullable(packRun),
	running: flag,
	cluster: flag,
	interrupted: flag,
	reload: v.picklist(['reload', 'restart', 'unknown']),
	restart: v.nullable(
		v.object({
			operation: packOperation,
			loaded: v.picklist(['waiting', 'loaded', 'unknown']),
			command: text
		})
	),
	update_available: flag
});
export type PackStatus = v.InferOutput<typeof packStatus>;

const org = v.object({ id: text, name: text });
export type OrganizationScope = v.InferOutput<typeof org>;
const ownedObject = v.object({ name: text, pending: v.optional(flag) });
const ownership = v.object({
	api: v.optional(
		v.object({
			policies: v.optional(v.array(ownedObject)),
			role: v.optional(ownedObject),
			user: v.optional(ownedObject)
		})
	),
	indexer: v.optional(
		v.object({
			role: v.optional(ownedObject),
			mapping: v.optional(ownedObject),
			user: v.optional(ownedObject)
		})
	)
});
const connection = v.object({
	id: text,
	name: text,
	scope,
	org_id: text,
	enabled: flag,
	sync: v.object({
		agents: flag,
		alerts: v.optional(flag, false),
		vulnerabilities: v.optional(flag, false),
		sca: v.optional(flag, false),
		inventory: v.optional(flag, false)
	}),
	agent_group: text,
	api_url: text,
	api_user: text,
	api_password: v.pipe(
		text,
		v.transform((value) => value !== '')
	),
	indexer_url: text,
	indexer_user: text,
	indexer_password: v.pipe(
		text,
		v.transform((value) => value !== '')
	),
	ca_certs: text,
	dashboard_url: text,
	request_budget_count: v.number(),
	version: text,
	cluster_name: text,
	last_test_at: TimeMsOr0,
	last_test_ok: flag,
	setup_objects: ownership,
	setup_running: flag,
	orphaned: flag
});
export type Connection = v.InferOutput<typeof connection>;
const listEntry = v.object({ ...connection.entries, events: eventStatus });
export type ConnectionListEntry = v.InferOutput<typeof listEntry>;
const connectionList = v.object({ connections: v.array(listEntry), organizations: v.array(org) });

const permission = v.object({
	action: text,
	resource: text,
	purpose: text,
	note: v.optional(text),
	denied: v.optional(texts)
});
const testResult = v.object({
	ok: flag,
	stored: flag,
	tested_at: TimeMsOr0,
	stages: v.array(
		v.object({
			id: text,
			subject: v.optional(text),
			state: v.picklist(['ok', 'failed', 'warning', 'skipped']),
			message: text
		})
	),
	missing_permissions: v.array(permission),
	unreadable_indices: texts,
	hidden_values: texts
});
export type TestResult = v.InferOutput<typeof testResult>;
const detail = v.object({
	...connection.entries,
	last_test: v.nullable(testResult),
	state_sync: v.optional(stateSyncs)
});
export type ConnectionDetail = v.InferOutput<typeof detail>;

const roles = v.object({
	api: v.object({
		name: text,
		policies: v.array(v.object({ name: text, actions: texts, resources: texts }))
	}),
	indexer: v.object({
		name: text,
		cluster_permissions: texts,
		index_patterns: v.array(v.object({ pattern: text, purpose: text, since_version: text })),
		allowed_actions: texts
	}),
	notes: texts
});
export type Roles = v.InferOutput<typeof roles>;

const steps = nullableList(
	v.object({
		target: v.picklist(['api', 'indexer']),
		what: text,
		done: v.picklist(['created', 'updated', 'linked', 'unlinked', 'kept', 'removed', 'gone', '']),
		error: v.optional(text)
	})
);
export type SetupStep = v.InferOutput<typeof steps>[number];
const setupResult = v.object({ ok: flag, steps, error: text, collision: flag });
export type SetupResult = v.InferOutput<typeof setupResult>;
const deleteResult = v.object({ deleted: text, steps, left_in_wazuh: nullableList(text), error: text });
export type DeleteResult = v.InferOutput<typeof deleteResult>;

const eventTarget = v.object({
	...eventStatus.entries,
	events: nullableList(text),
	include_file_names: flag,
	custom_fields: flag,
	request_budget_count: v.number(),
	effective_request_budget_count: v.number(),
	syslog_address: text,
	file_path: text,
	eligible_event_types: texts
});
export type EventTarget = v.InferOutput<typeof eventTarget>;
export type EventInput = Partial<
	Pick<
		EventTarget,
		| 'enabled'
		| 'mode'
		| 'events'
		| 'include_file_names'
		| 'custom_fields'
		| 'request_budget_count'
		| 'syslog_address'
	>
>;

export interface Logins {
	api_user: string;
	api_password: string;
	indexer_user: string;
	indexer_password: string;
}
export type ConnectionInput = Partial<
	Logins & { sync: Partial<Connection['sync']> } & Pick<
			Connection,
			| 'name'
			| 'agent_group'
			| 'scope'
			| 'org_id'
			| 'api_url'
			| 'indexer_url'
			| 'ca_certs'
			| 'dashboard_url'
			| 'request_budget_count'
		>
>;

export function listConnections(signal?: AbortSignal) {
	return api(wrapped(connectionList), connections, { signal });
}
export function getConnection(id: string, signal?: AbortSignal) {
	return api(wrapped(detail), connectionPath(id), { signal });
}
export function createConnection(body: ConnectionInput) {
	return api(wrapped(connection), connections, { method: 'POST', body });
}
export function updateConnection(id: string, body: ConnectionInput) {
	return api(wrapped(connection), connectionPath(id), { method: 'PATCH', body });
}
export function setupConnection(id: string, body: Partial<Logins>) {
	return api(wrapped(setupResult), `${connectionPath(id)}/setup`, { method: 'POST', body });
}
export function deleteConnection(id: string, body: Partial<Logins>) {
	return api(wrapped(deleteResult), connectionPath(id), { method: 'DELETE', body });
}
export function testConnection(id: string, signal?: AbortSignal) {
	return api(wrapped(testResult), `${connectionPath(id)}/test`, { method: 'POST', signal });
}
export function getRoles(signal?: AbortSignal) {
	return api(wrapped(roles), `${base}/roles`, { signal });
}
export function getEventTarget(id: string, signal?: AbortSignal) {
	return api(wrapped(eventTarget), eventsPath(id), { signal });
}
export function updateEventTarget(id: string, body: EventInput) {
	return api(wrapped(eventTarget), eventsPath(id), { method: 'PATCH', body });
}
export function sendTestEvent(id: string, signal?: AbortSignal) {
	return api(wrapped(loopback), `${eventsPath(id)}/test`, { method: 'POST', signal });
}
export async function listEventDeliveries(id: string, options: RequestOptions = {}) {
	const out = await api(
		wrapped(v.object({ deliveries: nullableList(Delivery) })),
		`${eventsPath(id)}/deliveries`,
		{
			...options,
			query: { limit: 50 }
		}
	);
	return out.deliveries;
}

export function getPackStatus(id: string, signal?: AbortSignal) {
	return api(wrapped(packStatus), `${connectionPath(id)}/pack`, { signal });
}
export function startPack(id: string, operation: v.InferOutput<typeof packOperation>, signal?: AbortSignal) {
	return api(wrapped(packRun), `${connectionPath(id)}/pack/${operation}`, { method: 'POST', signal });
}

export const agentStates = ['active', 'disconnected', 'pending', 'never_connected'] as const;
export type AgentState = (typeof agentStates)[number];
const agent = v.object({
	agent_version: text,
	connection_id: text,
	agent_id: text,
	name: text,
	os: v.object({ name: text, platform: text, version: text, arch: text }),
	version: text,
	outdated: flag,
	manager: flag,
	status: text,
	last_keepalive_at: TimeMsOr0,
	groups: nullableList(text),
	device_id: text,
	device_name: text,
	link_kind: text,
	linked_by: text,
	gone_at: TimeMsOr0
});
export type WazuhAgent = v.InferOutput<typeof agent>;
const deviceAgent = v.object({
	...agent.entries,
	connection_name: text,
	dashboard_url: text,
	state: v.optional(v.nullable(deviceState)),
	/** The device's imported alerts from this connection; null when it imports none and none are stored */
	alerts: v.optional(v.nullable(deviceAlerts), null)
});
const deviceAgents = v.object({
	agent_sync_enabled: v.optional(flag, false),
	agents: v.array(deviceAgent)
});
export type DeviceAgents = v.InferOutput<typeof deviceAgents>;

const count = v.number();
const page = { total_count: count, offset: count, limit: count };
const agentsPage = v.object({ ...page, agents: v.array(agent) });
export interface AgentFilters {
	status?: string;
	linked?: 'yes' | 'no';
	outdated?: 'yes' | 'no';
	gone?: 'yes' | 'no' | 'all';
	search?: string;
}
const pair = v.object({ agent_id: text, device_id: text });
export type SuggestionPair = v.InferOutput<typeof pair>;
const suggestion = v.object({
	...pair.entries,
	agent_version: text,
	suggestion_version: text,
	agent_name: text,
	device_name: text,
	score: count,
	reasons: nullableList(text),
	candidate_count: count,
	state: text
});
export type Suggestion = v.InferOutput<typeof suggestion>;
const suggestionsPage = v.object({ ...page, suggestions: v.array(suggestion) });
const outcome = v.object({ ...pair.entries, outcome: text });
export type SuggestionOutcome = v.InferOutput<typeof outcome>;
const coverage = v.object({
	has_agent_data: flag,
	device_count: count,
	devices_without_agent_count: count,
	agents_without_device_count: count,
	disconnected_count: count,
	outdated_count: count,
	never_connected_count: count,
	suggestions_open_count: count,
	last_sync_at: TimeMsOr0,
	last_sync_error: text,
	last_sync_complete: flag,
	last_sync_notes: nullableList(text)
});
export type AgentCoverage = v.InferOutput<typeof coverage>;
const keptFields = v.object({
	fields: nullableList(v.object({ key: text })),
	visible_to_device_view: v.optional(texts, [])
});

export function getDeviceAgents(id: string, signal?: AbortSignal) {
	return api(wrapped(deviceAgents), `/api/devices/${encodeURIComponent(id)}/wazuh`, { signal });
}
export function listAgents(
	id: string,
	query: AgentFilters & { offset?: number; limit?: number },
	signal?: AbortSignal
) {
	return api(wrapped(agentsPage), `${connectionPath(id)}/agents`, { query: { ...query }, signal });
}
export function getAgentCoverage(id: string, signal?: AbortSignal) {
	return api(wrapped(coverage), `${connectionPath(id)}/coverage`, { signal });
}
export function syncAgents(id: string) {
	return api(wrapped(v.object({ complete: flag, error: text })), `${connectionPath(id)}/sync`, {
		method: 'POST'
	});
}
/**
 * Reads every linked agent's configuration checks again: the first ones
 * now, the rest oldest first at the reader's pace. Busy (409) while the
 * reader holds them; it then reads the agents itself.
 */
export function readSCA(id: string) {
	return api(
		wrapped(
			v.object({ agent_count: v.number(), waiting_agent_count: v.optional(v.number(), 0), error: text })
		),
		`${connectionPath(id)}/sca/read`,
		{ method: 'POST' }
	);
}
export function listSuggestions(
	id: string,
	offset: number,
	limit: number,
	deviceID: string,
	signal?: AbortSignal
) {
	return api(wrapped(suggestionsPage), `${connectionPath(id)}/suggestions`, {
		query: { offset, limit, device_id: deviceID || undefined },
		signal
	});
}
const suggestionResults = wrapped(v.object({ outcomes: v.array(outcome) }));
type ReviewedPair = Pick<Suggestion, 'agent_id' | 'device_id' | 'agent_version' | 'suggestion_version'>;

export function isAgentReviewChanged(error: unknown): boolean {
	return error instanceof ApiError && error.code === 'wazuh_review_changed';
}

export async function decideSuggestions(id: string, action: 'confirm' | 'reject', pairs: ReviewedPair[]) {
	try {
		return await api(suggestionResults, `${connectionPath(id)}/suggestions/${action}`, {
			method: 'POST',
			body: { pairs }
		});
	} catch (error) {
		if (error instanceof ApiError && isAgentReviewChanged(error)) {
			const result = v.safeParse(suggestionResults, error.data);
			if (result.success) return result.output;
		}
		throw error;
	}
}

export function changeAgentLink(id: string, row: WazuhAgent, deviceID?: string) {
	return api(
		wrapped(agent),
		`${connectionPath(id)}/agents/${encodeURIComponent(row.agent_id)}/link`,
		deviceID
			? { method: 'PUT', body: { device_id: deviceID, agent_version: row.agent_version } }
			: { method: 'DELETE', query: { agent_version: row.agent_version } }
	);
}
export function getKeptFields(id: string, signal?: AbortSignal) {
	return api(wrapped(keptFields), `${connectionPath(id)}/fields`, { signal });
}
export function setKeptFields(id: string, add: string[], release: string[], expected: string[]) {
	return api(wrapped(keptFields), `${connectionPath(id)}/fields`, {
		method: 'POST',
		body: { keys: add, release_keys: release, expected_keys: expected }
	});
}
