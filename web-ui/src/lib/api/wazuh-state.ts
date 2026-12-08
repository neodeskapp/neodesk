import * as v from 'valibot';
import { api, TimeMsOr0, wrapped } from './client.ts';

export const stateKinds = ['vulnerabilities', 'sca', 'inventory'] as const;
export type StateKind = (typeof stateKinds)[number];

export const stateStatuses = [
	'available',
	'sync_disabled',
	'no_indexer_login',
	'version_unknown',
	'unsupported_version',
	'manager_agent',
	'manager_unknown',
	'awaiting_sync',
	'index_missing',
	'no_scan',
	'not_linked',
	'connection_required',
	'policy_missing',
	'link_changed',
	'error'
] as const;
export type StateStatus = (typeof stateStatuses)[number];

const status = v.picklist(stateStatuses);
const text = v.string();
const count = v.number();
const maybeCount = v.nullable(count);
export const severities = ['critical', 'high', 'medium', 'low'] as const;
export const checkResults = ['passed', 'failed', 'not_applicable'] as const;

const finding = v.object({ id: text, score: count, severity: text });
const vulnerability = v.object({
	...finding.entries,
	package_name: text,
	package_version: text,
	detected_at: TimeMsOr0,
	reference_urls: v.array(text)
});
const policy = v.object({
	id: text,
	name: text,
	score: count,
	pass_count: count,
	fail_count: count,
	not_applicable_count: count,
	last_scan_at: TimeMsOr0,
	/** SHA-256 of the policy file as Wazuh lists it, '' when Wazuh doesn't say */
	file_hash: v.optional(text, '')
});
const check = v.object({
	id: count,
	title: text,
	rationale: v.optional(text, ''),
	description: text,
	remediation: text,
	result: v.picklist([...checkResults, ''])
});
const inventoryItem = v.object({
	name: text,
	version: v.optional(text),
	vendor: v.optional(text),
	architecture: v.optional(text),
	description: v.optional(text),
	browser: v.optional(text),
	status: v.optional(text),
	type: v.optional(text),
	id: v.optional(text),
	mac_address: v.optional(text)
});
export type InventoryItem = v.InferOutput<typeof inventoryItem>;

export const deviceState = v.object({
	vulnerabilities_state: status,
	vulnerabilities_at: TimeMsOr0,
	vulnerabilities: v.nullable(
		v.object({
			critical: count,
			high: count,
			medium: count,
			low: count,
			worst_cve: v.nullable(finding),
			last_detection_at: TimeMsOr0
		})
	),
	sca_state: status,
	sca_at: TimeMsOr0,
	/** While Wazuh has no scan result, or NeoDesk hasn't read one yet: when NeoDesk asks again */
	sca_next_at: v.optional(TimeMsOr0, null),
	/** The NeoDesk client's policy file the device's report says NeoDesk placed, '' none */
	sca_policy_file: v.optional(text, ''),
	/**
	 * Where that policy's results stand in Wazuh, told apart by the file hash
	 * Wazuh lists: '' when that can't be told
	 */
	sca_policy_results: v.optional(v.picklist(['', 'current', 'earlier', 'not_listed']), ''),
	sca: v.nullable(
		v.object({
			score: maybeCount,
			last_scan_at: TimeMsOr0,
			policies: v.array(policy),
			policies_truncated: v.boolean()
		})
	),
	inventory_state: status,
	inventory_at: TimeMsOr0,
	inventory: v.nullable(
		v.object({
			serial_number: text,
			mac_addresses: v.nullable(v.array(text)),
			network_cards: v.optional(v.array(v.object({ name: text, mac_address: text }))),
			network_card_count: v.optional(count),
			hotfix_count: count,
			service_count: maybeCount,
			user_count: maybeCount,
			browser_extension_count: maybeCount
		})
	)
});
export type DeviceState = v.InferOutput<typeof deviceState>;

const sync = v.object({
	state: status,
	last_complete_round_at: TimeMsOr0,
	state_agent_count: count,
	waiting_agent_count: count,
	last_error: text,
	last_error_at: TimeMsOr0,
	page_agent_count: v.optional(count),
	/** Configuration checks only: agents Wazuh had no scan result for at the last read */
	no_scan_agent_count: v.optional(count, 0),
	/** Configuration checks only: the next read of an agent without a result */
	next_read_at: v.optional(TimeMsOr0, null)
});
export const stateSyncs = v.object({ vulnerabilities: sync, sca: sync, inventory: sync });

export const inventoryKinds = [
	'network-cards',
	'hotfixes',
	'services',
	'users',
	'browser-extensions',
	'packages'
] as const;
export type InventoryKind = (typeof inventoryKinds)[number];
export type StateListTarget =
	{ kind: 'vulnerabilities' } | { kind: 'sca'; policy: string } | { kind: InventoryKind };

const page = {
	state: status,
	offset: count,
	limit: count,
	total_count: count,
	has_more: v.boolean(),
	cached_at: TimeMsOr0
};
export type PagePosition = Pick<
	v.InferOutput<v.ObjectSchema<typeof page, undefined>>,
	'offset' | 'limit' | 'has_more'
>;

export async function getStateList(
	id: string,
	target: StateListTarget,
	query: {
		connection_id: string;
		offset: number;
		limit: number;
		severity?: string;
		search?: string;
		result?: string;
	},
	signal?: AbortSignal
) {
	const base = `/api/devices/${encodeURIComponent(id)}/wazuh`;
	const options = { query, signal };
	switch (target.kind) {
		case 'vulnerabilities':
			return {
				kind: target.kind,
				...(await api(
					wrapped(v.object({ ...page, items: v.array(vulnerability) })),
					`${base}/vulnerabilities`,
					options
				))
			};
		case 'sca':
			return {
				kind: target.kind,
				...(await api(
					wrapped(v.object({ ...page, items: v.array(check) })),
					`${base}/sca/${encodeURIComponent(target.policy)}/checks`,
					options
				))
			};
		default:
			return {
				kind: target.kind,
				...(await api(
					wrapped(v.object({ ...page, items: v.array(inventoryItem) })),
					`${base}/inventory/${target.kind}`,
					options
				))
			};
	}
}

const vulnerableDevice = v.object({
	device_id: text,
	device_name: text,
	critical: count,
	high: count,
	worst_cve: v.nullable(finding)
});

export function getMostVulnerable(signal?: AbortSignal) {
	return api(
		wrapped(v.object({ devices: v.array(vulnerableDevice) })),
		'/api/integrations/wazuh/most-vulnerable',
		{ signal }
	);
}
