/**
 * What the account may do across the Wazuh connections, as the list
 * answered it: serverWide is an account of the whole server, which makes
 * connections of the server and the server-wide choices of an
 * organization's connection (its group, the whole manager, the content
 * pack, the API event mode and the indexer login on a Wazuh several
 * organizations may share). The sections hide what the server would
 * refuse an organization's admin.
 */
export const wazuhReach = $state({ serverWide: false });

/** An organization's connection on a Wazuh it may share: one agent group */
export function oneGroup(connection: { scope: string; whole_manager?: boolean }) {
	return connection.scope === 'organization' && !connection.whole_manager;
}
