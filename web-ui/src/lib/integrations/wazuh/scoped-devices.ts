import { listDevices } from '#lib/api/devices.ts';
import { listOrgDevices } from '#lib/api/orgs.ts';
import { listAgents, type Connection } from '#lib/api/wazuh.ts';

export function canListScopedDevices(
	connection: Pick<Connection, 'scope'>,
	can: (permission: string) => boolean
): boolean {
	return can('device.view') && (connection.scope === 'server' || can('user.view'));
}

export async function listScopedDevices(connection: Connection, signal: AbortSignal) {
	const [devices, members] = await Promise.all([
		listDevices({}, signal),
		connection.scope === 'organization' ? listOrgDevices(connection.org_id, signal) : null
	]);
	const memberIds = members && new Set(members.map((device) => device.device_id));
	return devices.filter(
		(device) =>
			!device.remote_target &&
			!device.soft_deleted &&
			device.device_type !== 'quick_support' &&
			(!memberIds || memberIds.has(device.id))
	);
}

export async function linkedDeviceIds(id: string, signal: AbortSignal): Promise<Set<string>> {
	const ids = new Set<string>();
	for (let offset = 0; ;) {
		const page = await listAgents(id, { linked: 'yes', offset, limit: 500 }, signal);
		for (const agent of page.agents) ids.add(agent.device_id);
		offset += page.agents.length;
		if (offset >= page.total_count || !page.agents.length) return ids;
	}
}
