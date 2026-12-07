import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import https from 'node:https';
import { isIP } from 'node:net';
import os from 'node:os';
import path from 'node:path';

const recordings = new URL('../../neodesk-server/console/wazuh/testdata/v4/', import.meta.url);

async function recorded(name: string) {
	return JSON.parse(await fs.readFile(new URL(`${name}.json`, recordings), 'utf8')) as {
		status: number;
		body: { data: Record<string, unknown> };
	};
}

/** The Wazuh API used by a connection test. NeoDesk calls it over verified HTTPS. */
export async function wazuhFixture(hosts: string[], labelDeviceId?: string) {
	const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'e2e-wazuh-'));
	let missingPermission = true;
	try {
		const certPath = path.join(dir, 'ca.pem');
		const keyPath = path.join(dir, 'key.pem');
		const names = hosts.map((host) => {
			if (isIP(host)) return `IP:${host}`;
			if (!/^[\w.-]+$/.test(host)) throw new Error('Invalid callback host');
			return `DNS:${host}`;
		});
		execFileSync(
			'openssl',
			[
				'req',
				'-x509',
				'-newkey',
				'rsa:2048',
				'-nodes',
				'-days',
				'1',
				'-subj',
				'/CN=wazuh.example.com',
				'-addext',
				`subjectAltName=${names.join(',')}`,
				'-keyout',
				keyPath,
				'-out',
				certPath
			],
			{ stdio: 'ignore' }
		);
		const cert = await fs.readFile(certPath, 'utf8');
		const key = await fs.readFile(keyPath);
		const routes = new Map([
			['POST /security/user/authenticate', await recorded('authenticate')],
			['GET /', await recorded('root')],
			['GET /cluster/status', await recorded('cluster_status')],
			['GET /security/users/me/policies', await recorded('me_policies')]
		]);
		if (labelDeviceId) {
			const labels = await recorded('agent_labels');
			labels.body.data.labels = [{ key: 'neodesk.device_id', value: labelDeviceId, hidden: 'no' }];
			const agents = await recorded('agents_three');
			const items = agents.body.data.affected_items as { id: string; status: string; version?: string }[];
			const disconnected = items.find((item) => item.id === '001');
			if (disconnected) {
				disconnected.status = 'disconnected';
				disconnected.version = 'Wazuh v4.10.5';
			}
			routes.set('GET /agents', agents);
			routes.set('GET /agents/002/config/agent/labels', labels);
		}
		const apiUser = 'e2e-wazuh-reader';
		const apiPassword = randomBytes(18).toString('hex');
		const basic = 'Basic ' + Buffer.from(`${apiUser}:${apiPassword}`).toString('base64');
		const server = https.createServer({ cert, key }, (request, response) => {
			const route = `${request.method} ${request.url?.split('?')[0]}`;
			if (route === 'POST /security/user/authenticate' && request.headers.authorization !== basic) {
				response.writeHead(401).end();
				return;
			}
			const record = routes.get(route);
			if (!record) {
				response.writeHead(404).end();
				return;
			}
			const body = structuredClone(record.body);
			if (missingPermission && route === 'GET /security/users/me/policies') {
				body.data['agent:read'] = { 'agent:id:*': 'allow', 'agent:id:007': 'deny' };
			}
			response.writeHead(record.status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
		});
		await new Promise<void>((resolve, reject) => {
			server.once('error', reject);
			server.listen(0, '0.0.0.0', resolve);
		});
		const listening = server.address();
		if (!listening || typeof listening === 'string') throw new Error('Wazuh fixture did not listen on TCP');

		return {
			cert,
			credentials: { api_user: apiUser, api_password: apiPassword },
			port: listening.port,
			allowAgentRead: () => (missingPermission = false),
			close: () =>
				new Promise<void>((resolve) => {
					server.close(() => resolve());
					server.closeAllConnections();
				})
		};
	} finally {
		await fs.rm(dir, { recursive: true, force: true });
	}
}
