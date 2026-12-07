import type { PagePosition, StateListTarget, StateStatus } from '#lib/api/wazuh-state.ts';

export function stateView(status: StateStatus, admin: boolean) {
	switch (status) {
		case 'available':
			return 'data';
		case 'connection_required':
		case 'link_changed':
		case 'policy_missing':
		case 'not_linked':
			return status;
		default:
			return admin ? status : 'hidden';
	}
}

export const fieldChoices = {
	agents: ['wazuh_agent', 'wazuh_agent_version'],
	critical: ['wazuh_critical_vulnerabilities'],
	high: ['wazuh_high_vulnerabilities'],
	sca: ['wazuh_sca_score'],
	serial: ['wazuh_serial_number']
} as const;
export type FieldChoice = keyof typeof fieldChoices;
export const choices = Object.keys(fieldChoices) as FieldChoice[];

export function fieldChanges(kept: string[], selected: FieldChoice[], preservePartialAgents = false) {
	const desired: string[] = selected.flatMap((choice) => [...fieldChoices[choice]]);
	if (preservePartialAgents) {
		desired.push(...fieldChoices.agents.filter((key) => kept.includes(key)));
	}
	const add = desired.filter((key) => !kept.includes(key));
	const release = kept.filter((key) => !desired.includes(key));
	return { add, release, disclose: add.some((key) => !fieldChoices.agents.some((agent) => agent === key)) };
}

export const listLimit = 25;
const listWindow = 10_000;

export function findingSearch(raw: string): string {
	const encoder = new TextEncoder();
	const text = raw.replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
	const bytes = encoder.encode(text);
	return bytes.length <= 64
		? text
		: new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 64)).replace(/�$/, '').trimEnd();
}

export function listQuery(
	target: StateListTarget,
	connection: string,
	offset: number,
	filter: { severity?: string; search?: string; result?: string }
) {
	const base = { connection_id: connection, offset, limit: listLimit };
	if (target.kind === 'vulnerabilities') {
		return {
			...base,
			severity: filter.severity || undefined,
			search: findingSearch(filter.search ?? '') || undefined
		};
	}
	return target.kind === 'sca' ? { ...base, result: filter.result || undefined } : base;
}

export function listOffset(page: PagePosition, direction: -1 | 1) {
	if (direction === -1) return Math.max(0, page.offset - page.limit);
	return page.has_more ? Math.min(listWindow - page.limit, page.offset + page.limit) : page.offset;
}

export function referenceLinks(references: string[]) {
	return [...new Set(references)]
		.filter((address) => {
			if (!address.startsWith('https://') || /[\\\s]/.test(address)) return false;
			const url = URL.parse(address);
			return url?.protocol === 'https:' && url.hostname && !url.username && !url.password;
		})
		.slice(0, 4);
}
