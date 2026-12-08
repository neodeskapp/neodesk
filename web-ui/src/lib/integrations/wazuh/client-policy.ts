import type { Connection, PolicyProduct } from '#lib/api/wazuh.ts';

/** The systems' and products' names, which stay as they are in every language */
export const systemLabels: Record<'windows' | 'linux', string> = { windows: 'Windows', linux: 'Linux' };
export const productLabels: Record<PolicyProduct, string> = {
	'neodesk-desktop': 'NeoDesk Desktop',
	'neodesk-companion': 'NeoDesk Companion',
	'neodesk-headless': 'NeoDesk Headless'
};

/** The server's warnings of the policy whose words the console knows, as string keys */
const known = new Set([
	'id_server_unset',
	'id_server_invalid',
	'relay_invalid',
	'key_unset',
	'key_invalid',
	'min_version_invalid'
]);

/**
 * Why checks are left out of the connection's policy, as string keys:
 * only while its switch is on, and only the warnings the console has
 * words for (another one reads as the generic one).
 */
export function policyWarningKeys(c: Pick<Connection, 'sca_policy' | 'sca_policy_warnings'>): string[] {
	if (!c.sca_policy) return [];
	return c.sca_policy_warnings.map((w) =>
		known.has(w) ? `wazuh_policy.warn_${w}` : 'wazuh_policy.warn_other'
	);
}

/** Whether the agent's install, takeover and upgrade wait for the connection's agents sync */
export function needsAgentsSync(s: { agents_sync: boolean }, action: string): boolean {
	return !s.agents_sync && action !== 'remove';
}
