import * as v from 'valibot';
import { api, TimeMsOr0, wrapped, type RequestOptions } from './client.ts';
import { Delivery } from './forwarding.ts';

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
	delay_seconds: v.number()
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
const ownedObject = v.object({ name: text });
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
const detail = v.object({ ...connection.entries, last_test: v.nullable(testResult) });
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
	Logins &
		Pick<
			Connection,
			| 'name'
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
