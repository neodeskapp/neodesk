import type { APIResponse, Page } from '@playwright/test';
import { expect, expectNoAxeViolations, safeRequestFetch, test } from './fixtures.ts';
import { authFile, UI } from './roles.ts';
import { ownAddresses } from './sinks.ts';
import { wazuhFixture } from './wazuh-fixture.ts';

const base = '/api/integrations/wazuh/connections';

async function api(page: Page) {
	const boot = await safeRequestFetch(page, '/api/console/bootstrap', {
		headers: { Accept: 'application/json' }
	});
	const { csrfToken } = (await boot.json()) as { csrfToken: string };
	const headers = { Accept: 'application/json', 'X-CSRF-Token': csrfToken };
	return (method: string, url: string, data?: object) =>
		safeRequestFetch(page, url, { method, headers, data });
}

async function data<T>(response: APIResponse): Promise<T> {
	expect(response.ok(), `${response.status()} ${await response.text()}`).toBe(true);
	return ((await response.json()) as { data: T }).data;
}

test('creates a Wazuh connection, reports failed and repeated tests, and enables file delivery', async ({
	page,
	browserName
}) => {
	// Only one connection on the stack can claim the events file.
	test.skip(browserName !== 'chromium', 'claims the shared event file once');
	test.setTimeout(110_000);
	const call = await api(page);
	const hosts = ownAddresses();
	const candidates = hosts.slice(0, process.env.E2E_CALLBACK_HOST ? 1 : 6);
	expect(hosts.length, 'the stack needs a callback host for the HTTPS fixture').toBeGreaterThan(0);
	const sink = await wazuhFixture(hosts);
	const name = `Wazuh office ${Date.now().toString(36)}`;
	const credentials = { ...sink.credentials, ca_certs: sink.cert };
	let host: string | undefined;
	try {
		// Choose an address the stack can reach, as for other outgoing integrations.
		for (const candidate of candidates) {
			const probe = await data<{ id: string }>(
				await call('POST', base, {
					name: 'Wazuh fixture probe',
					api_url: `https://${candidate}:${sink.port}`,
					...credentials
				})
			);
			try {
				const result = await data<{ stages: { id: string; state: string }[] }>(
					await call('POST', `${base}/${probe.id}/test`, {})
				);
				if (result.stages.some((stage) => stage.id === 'api.login' && stage.state === 'ok')) {
					host = candidate;
					break;
				}
			} finally {
				await call('DELETE', `${base}/${probe.id}`);
			}
		}
		expect(host, 'the stack must reach the HTTPS Wazuh fixture').toBeDefined();

		await page.setViewportSize({ width: 390, height: 844 });
		await page.goto(`${UI}/settings?tab=integrations#wazuh-section`);
		const section = page.getByRole('region', { name: 'Wazuh', exact: true });
		const add = section.getByRole('button', { name: 'Add Wazuh connection' });
		await expect(add).toBeEnabled();
		await add.focus();
		await page.keyboard.press('Enter');

		const create = page.getByRole('dialog', { name: 'Add Wazuh connection' });
		await expect(create.getByLabel('Name', { exact: true })).toBeFocused();
		await create.getByLabel('Name', { exact: true }).fill(name);
		await create.getByLabel('API address', { exact: true }).fill(`https://${host}:${sink.port}`);
		await create.getByLabel('CA certificates').fill(sink.cert);
		await create.getByRole('radio', { name: 'I created them myself' }).check();
		await create.getByLabel('API user', { exact: true }).fill(credentials.api_user);
		await create.getByLabel('API password', { exact: true }).fill(credentials.api_password);
		await expectNoAxeViolations(page, '.sheet');
		await create.getByRole('button', { name: 'Save', exact: true }).click();

		const detail = page.getByRole('dialog', { name, exact: true });
		await expect(detail).toBeVisible();
		const run = detail.getByRole('button', { name: 'Test connection' });
		await run.click();
		await expect(detail.getByRole('heading', { name: 'Missing permissions' })).toBeVisible();
		await expect(detail.getByText('agent:id:007', { exact: true })).toBeVisible();
		await expect(detail.getByText('API certificate', { exact: true })).toBeVisible();
		await expect(detail.getByText('API sign-in', { exact: true })).toBeVisible();
		await expect(detail.getByText('Connection test failed', { exact: true })).toBeVisible();
		await expectNoAxeViolations(page, '.sheet');

		sink.allowAgentRead();
		await run.click();
		await expect(detail.getByText('Connection test passed', { exact: true })).toBeVisible();
		await expect(detail.getByRole('heading', { name: 'Missing permissions' })).toHaveCount(0);

		const events = detail.getByRole('region', { name: 'Events to Wazuh', exact: true });
		const fileMode = events.getByRole('radio', { name: 'File', exact: true });
		await expect(fileMode).toBeChecked();
		await fileMode.focus();
		await page.keyboard.press('ArrowDown');
		await expect(events.getByRole('radio', { name: 'API', exact: true })).toBeChecked();
		await page.keyboard.press('ArrowUp');
		await expect(fileMode).toBeChecked();
		await events.getByRole('checkbox', { name: 'Send events to Wazuh', exact: true }).check();
		await events.getByRole('button', { name: 'Save event settings' }).click();
		await expect(events.getByText('Saved', { exact: true })).toBeVisible();
		await expect(events.getByText(/wazuh[\\/]neodesk\.json$/)).toBeVisible();
		await expect(events.getByRole('button', { name: 'Copy Event file path' })).toBeVisible();
		await expect(events.getByRole('button', { name: 'Copy Agent configuration' })).toBeVisible();
		await expectNoAxeViolations(page, '.sheet');
		expect(await detail.evaluate((sheet) => sheet.scrollWidth <= sheet.clientWidth)).toBe(true);
		expect(await detail.locator('.sheet-body').evaluate((body) => body.scrollWidth <= body.clientWidth)).toBe(
			true
		);
		await page.emulateMedia({ colorScheme: 'dark' });
		await expectNoAxeViolations(page, '.sheet');

		await events.getByRole('button', { name: 'Send a test event' }).click();
		await expect(events.getByText('Waiting for the test event', { exact: true })).toBeVisible();
		await expect(events.getByText('Arrival could not be checked', { exact: true })).toBeVisible({
			timeout: 20000
		});

		await page.keyboard.press('Escape');
		await expect(detail).toHaveCount(0);
		const row = section.getByRole('button', { name: new RegExp(name) });
		await expect(row.getByText('Sending events (File)')).toBeVisible();
		expect(
			await section.locator('.connections').evaluate((list) => list.scrollWidth <= list.clientWidth)
		).toBe(true);
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
		await row.click();
		await expect(detail.getByText('Connection test passed', { exact: true })).toBeVisible();
		await expect(detail.getByText('The connection changed during the test.', { exact: false })).toHaveCount(
			0
		);
	} finally {
		try {
			const list = await data<{ connections: { name: string; id: string }[] }>(await call('GET', base));
			for (const row of list.connections.filter((connection) => connection.name === name)) {
				await call('DELETE', `${base}/${row.id}`);
			}
		} finally {
			await sink.close();
		}
	}
});

test.describe('Wazuh connection permission', () => {
	test.use({ role: 'viewer' });

	test('hides the section and refuses the API without server settings permission', async ({ page }) => {
		await page.goto(`${UI}/settings?tab=integrations`);
		await expect(page.getByRole('button', { name: 'Add Wazuh connection' })).toHaveCount(0);
		await expect(page.getByRole('region', { name: 'Wazuh', exact: true })).toHaveCount(0);
		const response = await safeRequestFetch(page, base, { headers: { Accept: 'application/json' } });
		expect(response.status()).toBe(403);
	});
});

test('redacts private headers in failed test requests', async () => {
	const request = {
		fetch: async () => {
			throw new Error(
				[
					'Request timed out',
					'    - Cookie: synthetic-cookie',
					'    - set-cookie: synthetic-response-cookie',
					'    - X-CSRF-Token: synthetic-csrf',
					'    - Accept: application/json'
				].join('\n')
			);
		}
	};
	await expect(safeRequestFetch({ request }, base)).rejects.toThrow(
		/^Request timed out\n {4}- Accept: application\/json$/
	);
});

test('follows a Wazuh pack run through a reload and links the event result to the pack', async ({
	page,
	problems
}) => {
	problems.allow.push(/http 409: POST .*\/pack\/install$/, /status of 409/);
	const call = await api(page);
	const name = `Pack manager ${Date.now().toString(36)}`;
	const { id } = await data<{ id: string }>(
		await call('POST', base, {
			name,
			api_url: 'https://wazuh.example.com:55000'
		})
	);
	const path = `${base}/${id}/pack`;
	const declarations = '<list>etc/lists/neodesk-work-hours</list>';
	const run = {
		id: 'one',
		operation: 'install',
		stage: 'validate',
		result: '',
		stages: [
			{ id: 'upload', state: 'ok', message: 'Uploaded the pack files.' },
			{ id: 'declare', state: 'waiting', message: 'Add the missing list declarations.' },
			{ id: 'restore', state: 'waiting', message: 'Wazuh refused requests for a while.' }
		],
		restored: false,
		to_restore: [],
		error: ''
	};
	const pack = {
		shipped: { version: 12, files: ['0011-neodesk_rules.xml', 'neodesk-work-hours'] },
		reload: 'reload',
		restart: null,
		cluster: false,
		interrupted: false,
		update_available: false
	};
	let started = false;
	let complete = false;
	let refused = false;
	let reads = 0;
	await page.route(`**${path}`, async (route) => {
		reads++;
		await route.fulfill({
			json: {
				success: true,
				data: {
					...pack,
					running: started && !complete,
					installed: complete
						? {
								version: 12,
								files: [],
								partial: ['0012-neodesk_correlation.xml'],
								missing_lists: ['neodesk-work-hours'],
								installed_at: '2026-12-06T09:00:00.000Z',
								installed_by: ''
							}
						: null,
					run: started ? { ...run, result: complete ? 'partial' : '' } : null
				}
			}
		});
	});
	await page.route(`**${path}/install`, async (route) => {
		if (!refused) {
			refused = true;
			await route.fulfill({
				status: 409,
				json: { success: false, code: 'pack_busy', error: 'Another pack run is in progress.' }
			});
			return;
		}
		started = true;
		await route.fulfill({ status: 202, json: { success: true, data: run } });
	});
	await page.route(`**${base}/${id}/events`, async (route) => {
		const response = await safeRequestFetch(page, route.request().url(), {
			headers: { Accept: 'application/json' }
		});
		const body = await response.json();
		body.data.last_loopback = {
			state: 'not_found',
			stage: 'pipeline',
			message: 'The test event did not arrive.',
			delay_seconds: 0
		};
		await route.fulfill({ response, json: body });
	});
	try {
		await page.clock.install();
		await page.goto(`${UI}/settings?tab=integrations#wazuh-section`);
		await page.getByRole('button', { name: new RegExp(name) }).click();
		const region = page.getByRole('region', { name: 'Wazuh content pack' });
		const install = region.getByRole('button', { name: 'Install pack', exact: true });
		const confirm = page.getByRole('dialog', { name: 'Install pack', exact: true });
		await expect(install).toBeVisible();
		await install.click();
		await expect(confirm).toContainText('0011-neodesk_rules.xml');
		await expect(confirm).toContainText('analysisd');
		await expectNoAxeViolations(page, '.modal');
		await confirm.getByRole('button', { name: 'Install pack', exact: true }).click();
		await expect(region.getByText('Another pack run is in progress.')).toBeVisible();

		await install.click();
		await confirm.getByRole('button', { name: 'Install pack', exact: true }).click();
		await expect(region.getByText('Validating the configuration', { exact: true })).toBeVisible();
		await expect(region.getByText('Uploaded the pack files.')).toBeVisible();
		await expect(region.getByText('Waiting for you', { exact: true })).toBeVisible();
		await expect(region.getByText('Waiting', { exact: true })).toBeVisible();
		await expect(install).toHaveCount(0);

		await page.reload();
		await expect(region.getByText('Validating the configuration', { exact: true })).toBeVisible();
		complete = true;
		await expect(region.locator('pre')).toHaveText(declarations);
		await expect(region.getByRole('button', { name: 'Copy list declarations' })).toBeVisible();
		await expect(region.getByRole('button', { name: 'Install again' })).toBeVisible();
		await page.getByRole('link', { name: 'Open the Wazuh content pack' }).click();
		await expect(region).toBeFocused();
		await expectNoAxeViolations(page, '.sheet');

		// Prove the fake clock controls the poll before exercising teardown.
		const readWhileOpen = page.waitForResponse((response) => response.url().endsWith(path));
		await page.clock.fastForward(31_000);
		await readWhileOpen;

		await page.getByRole('button', { name: 'Close', exact: true }).last().click();
		await expect(region).toHaveCount(0);
		const readsAtClose = reads;
		const readAfterClose = page.waitForRequest((request) => request.url().endsWith(path), { timeout: 1_500 });
		await Promise.all([expect(readAfterClose).rejects.toThrow('Timeout'), page.clock.fastForward(31_000)]);
		expect(reads).toBe(readsAtClose);
	} finally {
		await call('DELETE', `${base}/${id}`);
	}
});

test('reviews a Wazuh agent suggestion and shows the linked agent only with the security permission', async ({
	page,
	browser,
	browserName,
	baseURL,
	problems
}) => {
	test.skip(
		browserName !== 'chromium',
		'the Wazuh agent sync exercises both account permissions in Chromium'
	);
	test.setTimeout(90_000);
	problems.allow.push(/http 409: DELETE .*\/agents\/002\/link\?agent_version=/, /status of 409/);
	const device = '900100001';
	const hosts = ownAddresses();
	const sink = await wazuhFixture(hosts, device);
	const call = await api(page);
	let connection = '';
	let syncError = '';
	try {
		for (const host of hosts.slice(0, process.env.E2E_CALLBACK_HOST ? 1 : 6)) {
			const { id } = await data<{ id: string }>(
				await call('POST', base, {
					name: 'Endpoint lab',
					api_url: `https://${host}:${sink.port}`,
					...sink.credentials,
					ca_certs: sink.cert,
					sync: { agents: true }
				})
			);
			connection = id;
			const sync = await data<{ complete: boolean; error: string }>(
				await call('POST', `${base}/${id}/sync`, {})
			);
			if (sync.complete && !sync.error) break;
			syncError = sync.error;
			await call('DELETE', `${base}/${id}`);
			connection = '';
		}
		expect(connection, `the stack must reach the HTTPS Wazuh fixture (${syncError})`).not.toBe('');

		await page.goto(`${UI}/devices?open=${device}`);
		const panel = page.getByRole('dialog');
		await panel.getByRole('tab', { name: 'Security', exact: true }).click();
		await expect(panel.getByText('This device has no linked Wazuh agent.')).toBeVisible();
		await panel.getByRole('link', { name: 'Review suggestions for this device' }).click();
		await page.getByLabel('Wazuh connection', { exact: true }).selectOption(connection);
		const suggestion = page.getByRole('row').filter({ hasText: 'pc-label-02' });
		await expect(suggestion).toContainText('Whoever administers that computer can set the label.');
		const selectPage = page.getByRole('checkbox', { name: 'Select all suggestions on this page' });
		await selectPage.focus();
		await page.keyboard.press('Space');
		await page.getByRole('button', { name: 'Confirm selected', exact: true }).click();
		await expect(page.getByText('Links confirmed: 1')).toBeVisible();

		await page.goto(`${UI}/devices?open=${device}`);
		await panel.getByRole('tab', { name: 'Security', exact: true }).click();
		await expect(panel.getByRole('heading', { name: 'pc-label-02' })).toBeVisible();
		await expect(panel.getByText('Connected', { exact: true })).toBeVisible();
		await expect(panel.getByText('Confirmed suggestion')).toBeVisible();

		await page.goto(`${UI}/settings/wazuh?connection=${connection}`);
		const agents = page.getByRole('table', { name: 'Wazuh agents' });
		await expect(agents.getByRole('button', { name: 'Link device pc-label-01', exact: true })).toBeVisible();
		await expectNoAxeViolations(page, '.wazuh-list');
		await agents.getByRole('button', { name: 'Unlink pc-label-02', exact: true }).click();
		const unlink = page.getByRole('dialog', { name: 'Unlink pc-label-02 from its device?' });
		const linkPath = `${base}/${connection}/agents/002/link`;
		await data(await call('DELETE', linkPath));
		await data(await call('PUT', linkPath, { device_id: '900100003' }));
		await unlink.getByRole('button', { name: 'Unlink', exact: true }).click();
		await expect(page.getByText('This changed meanwhile.', { exact: false })).toBeVisible();
		await expect(agents.getByRole('row').filter({ hasText: 'pc-label-02' })).toContainText(
			'demo-accounts-01'
		);
		await data(await call('DELETE', linkPath));
		await data(await call('PUT', linkPath, { device_id: device }));
		await data(await call('PUT', `${base}/${connection}/agents/001/link`, { device_id: '900100002' }));
		await data(await call('POST', `${base}/${connection}/fields`, {}));
		await page.goto(`${UI}/settings?tab=integrations&wazuhConnection=${connection}#wazuh-section`);
		const settings = page.getByRole('region', { name: 'Wazuh agents', exact: true });
		await settings.getByLabel('Wazuh agent group').fill('another-group');
		await settings.getByRole('button', { name: 'Save', exact: true }).click();
		const change = page.getByRole('dialog', { name: 'Change the Wazuh agent group?' });
		await expect(change.getByText(/confirm links again/)).toBeVisible();
		await change.getByRole('button', { name: 'Cancel', exact: true }).click();

		let bookmark = '';
		for (const [preset, name] of [
			['Wazuh agent disconnected', 'demo-reception-02'],
			['No Wazuh agent', 'demo-accounts-01']
		]) {
			await page.goto(`${UI}/devices`);
			const presets = page.getByRole('button', { name: 'Wazuh agent', exact: true });
			await expect(presets).toBeVisible();
			await presets.click();
			await page.getByRole('menuitem', { name: preset, exact: true }).click();
			await expect(page.getByRole('row').filter({ hasText: name })).toBeVisible();
			await expect(page.getByRole('row').filter({ hasText: 'demo-reception-01' })).toHaveCount(0);
			bookmark = page.url();
		}
		await data(await call('PATCH', `${base}/${connection}`, { sync: { agents: false } }));
		await page.goto(bookmark);
		const unavailable = page.getByText('The Wazuh filter is unavailable. Devices are shown without it.');
		await expect(unavailable).toBeVisible();
		await expect(page.getByRole('button', { name: 'Wazuh agent', exact: true })).toHaveCount(0);
		await expect(page.getByRole('row').filter({ hasText: 'demo-reception-01' })).toBeVisible();

		await data(await call('PATCH', `${base}/${connection}`, { sync: { agents: true } }));
		await data(await call('DELETE', `${base}/${connection}/fields`));
		await page.reload();
		await expect(unavailable).toBeVisible();
		await expect(page.getByRole('button', { name: 'Wazuh agent', exact: true })).toHaveCount(0);
		await expect(page.getByRole('row').filter({ hasText: 'demo-reception-01' })).toBeVisible();

		const operator = await browser.newContext({ baseURL, storageState: authFile('operator') });
		try {
			const restricted = await operator.newPage();
			await restricted.clock.install();
			const requests: string[] = [];
			restricted.on('request', (request) => {
				if (new URL(request.url()).pathname === `/api/devices/${device}/wazuh`) requests.push(request.url());
			});
			await restricted.goto(`${UI}/devices?open=${device}`);
			await expect(
				restricted.getByRole('dialog').getByRole('tab', { name: 'Overview', exact: true })
			).toBeVisible();
			const polled = restricted.waitForResponse(
				(response) => new URL(response.url()).pathname === `/api/devices/${device}`
			);
			await restricted.clock.fastForward(65_000);
			await polled;
			await restricted.clock.runFor(1_000);
			await expect(restricted.getByRole('tab', { name: 'Security', exact: true })).toHaveCount(0);
			expect(requests).toEqual([]);
		} finally {
			await operator.close();
		}
	} finally {
		try {
			if (connection) await call('DELETE', `${base}/${connection}`);
		} finally {
			await sink.close();
		}
	}
});

test('reads Wazuh device state and pages only while a list is open', async ({
	page,
	browser,
	baseURL,
	browserName
}) => {
	test.skip(browserName !== 'chromium', 'exercises both account permissions and advances the Chromium clock');
	const device = '900100001';
	const detail = `/api/devices/${device}`;
	const securityPath = `${detail}/wazuh`;
	const finding = {
		id: 'GHSA-recorded-001',
		score: 9.8,
		severity: 'critical',
		package_name: '<img src=x onerror=alert(1)>',
		package_version: '3.12.3',
		detected_at: '2026-12-06T23:32:00Z',
		reference_urls: ['https://example.test/advisory', 'javascript:alert(1)']
	};
	const when = '2026-12-07T04:30:00Z';
	const requests: URL[] = [];
	async function enableTab(contextPage: Page) {
		await contextPage.route(
			(url) => url.pathname === detail,
			async (route) => {
				const response = await route.fetch();
				const answer = await response.json();
				if (answer.data) answer.data.agent_sync_enabled = true;
				await route.fulfill({ response, json: answer });
			}
		);
	}

	await enableTab(page);
	await page.clock.install({ time: new Date('2026-12-07T04:30:40Z') });
	await page.route(
		(url) => url.pathname === securityPath || url.pathname.startsWith(`${securityPath}/`),
		async (route) => {
			const url = new URL(route.request().url());
			requests.push(url);
			if (url.pathname === securityPath) {
				await route.fulfill({
					json: {
						success: true,
						data: {
							agent_sync_enabled: true,
							agents: [
								{
									agent_version: 'recorded-registration',
									connection_id: 'connection-1',
									connection_name: 'Endpoint lab',
									agent_id: '001',
									name: 'fixture-agent',
									os: { name: 'Ubuntu', platform: 'ubuntu', version: '24.04', arch: 'x86_64' },
									version: 'Wazuh v4.14.11',
									outdated: false,
									manager: false,
									status: 'active',
									last_keepalive_at: when,
									groups: ['default'],
									device_id: device,
									device_name: 'demo-reception-01',
									link_kind: 'manual',
									linked_by: '',
									gone_at: null,
									dashboard_url: '',
									state: {
										vulnerabilities_state: 'available',
										vulnerabilities_at: when,
										vulnerabilities: {
											critical: 26,
											high: 0,
											medium: 0,
											low: 0,
											worst_cve: finding,
											last_detection_at: when
										},
										sca_state: 'available',
										sca_at: when,
										sca: {
											score: 51.58,
											last_scan_at: when,
											policies_truncated: false,
											policies: [
												{
													id: 'cis_ubuntu24-04',
													name: 'Ubuntu 24.04 policy',
													score: 51.58,
													pass_count: 49,
													fail_count: 46,
													not_applicable_count: 88,
													last_scan_at: when
												}
											]
										},
										inventory_state: 'available',
										inventory_at: when,
										inventory: {
											serial_number: 'RECORDED-001',
											mac_addresses: ['00:16:3e:00:01:02'],
											network_cards: [{ name: 'eth0', mac_address: '00:16:3e:00:01:02' }],
											network_card_count: 1,
											hotfix_count: 0,
											service_count: null,
											user_count: 2,
											browser_extension_count: 0
										}
									}
								}
							]
						}
					}
				});
				return;
			}
			const offset = Number(url.searchParams.get('offset'));
			const items = url.pathname.endsWith('/vulnerabilities')
				? offset
					? [{ ...finding, id: 'CVE-2026-7210' }]
					: [finding]
				: url.pathname.endsWith('/checks')
					? [
							{
								id: 35501,
								title: 'Recorded file permission check',
								result: 'failed',
								description: 'Recorded description',
								rationale: '<script>recorded rationale</script>',
								remediation: 'Review file permissions.'
							}
						]
					: [{ name: 'eth0', mac_address: '00:16:3e:00:01:02', type: 'ethernet' }];
			await route.fulfill({
				json: {
					success: true,
					data: {
						state: 'available',
						offset,
						limit: 25,
						total_count: 26,
						has_more: offset === 0,
						cached_at: when,
						items
					}
				}
			});
		}
	);
	await page.goto(`${UI}/devices?open=${device}`);
	const panel = page.getByRole('dialog');
	await panel.getByRole('tab', { name: 'Security', exact: true }).click();
	const vulnerabilities = panel.getByRole('region', { name: 'Vulnerabilities', exact: true });
	await expect(vulnerabilities.getByText('GHSA-recorded-001', { exact: false })).toBeVisible();
	await expect(panel.getByRole('region', { name: 'Configuration checks' })).toContainText(
		'Ubuntu 24.04 policy'
	);
	await expect(panel.getByRole('region', { name: 'Inventory' })).toContainText('RECORDED-001');
	await expect(panel.getByText('Unavailable on this Wazuh version')).toBeVisible();
	expect(requests.every((url) => url.pathname === securityPath)).toBe(true);
	await vulnerabilities.getByRole('button', { name: 'Show all' }).click();
	await expect(panel.getByText('<img src=x onerror=alert(1)>', { exact: true })).toBeVisible();
	await expect(panel.getByText('As of just now', { exact: true })).toBeVisible();
	const reference = panel.getByRole('link', { name: 'https://example.test/advisory' });
	await expect(reference).toHaveAttribute('rel', 'noopener noreferrer');
	await expect(reference).toHaveAttribute('target', '_blank');
	await expect(panel.getByRole('link', { name: 'javascript:alert(1)' })).toHaveCount(0);
	await expectNoAxeViolations(page, '.state-list');
	const callsBeforePoll = requests.filter((url) => url.pathname.endsWith('/vulnerabilities')).length;
	await page.clock.fastForward(65_000);
	await page.clock.runFor(1_000);
	expect(requests.filter((url) => url.pathname.endsWith('/vulnerabilities'))).toHaveLength(callsBeforePoll);
	await panel.getByRole('button', { name: 'Next page', exact: true }).click();
	await expect(panel.getByRole('heading', { name: 'CVE-2026-7210' })).toBeVisible();
	expect(requests.at(-1)?.searchParams.get('offset')).toBe('25');
	await panel.getByLabel('Severity', { exact: true }).selectOption('critical');
	await panel.getByLabel('Finding ID starts with').fill('GHSA');
	await panel.getByRole('button', { name: 'Apply filters' }).click();
	await expect(panel.getByRole('heading', { name: 'GHSA-recorded-001' })).toBeVisible();
	expect(Object.fromEntries(requests.at(-1)?.searchParams ?? [])).toMatchObject({
		connection_id: 'connection-1',
		offset: '0',
		severity: 'critical',
		search: 'GHSA'
	});

	await panel.getByRole('button', { name: 'Back to Security' }).click();
	await expect(vulnerabilities.getByRole('button', { name: 'Show all' })).toBeFocused();
	await panel.getByRole('button', { name: 'Ubuntu 24.04 policy' }).click();
	await panel.getByLabel('Result', { exact: true }).selectOption('failed');
	await panel.getByRole('button', { name: 'Apply filters' }).click();
	await expect(panel.getByRole('heading', { name: 'Recorded file permission check' })).toBeVisible();
	expect(requests.at(-1)?.searchParams.get('result')).toBe('failed');
	await expect(panel.getByText('<script>recorded rationale</script>', { exact: true })).toBeHidden();
	await panel.getByText('Rationale and remediation', { exact: true }).click();
	await expect(panel.getByText('<script>recorded rationale</script>', { exact: true })).toBeVisible();
	await panel.getByRole('button', { name: 'Back to Security' }).click();
	await panel.getByRole('region', { name: 'Inventory' }).getByRole('button', { name: 'Show all' }).click();
	await expect(panel.getByRole('heading', { name: 'eth0' })).toBeVisible();

	const operator = await browser.newContext({ baseURL, storageState: authFile('operator') });
	try {
		const restricted = await operator.newPage();
		await enableTab(restricted);
		await restricted.clock.install();
		const securityRequests: string[] = [];
		restricted.on('request', (request) => {
			if (new URL(request.url()).pathname.includes(securityPath)) securityRequests.push(request.url());
		});
		await restricted.goto(`${UI}/devices?open=${device}`);
		await expect(
			restricted.getByRole('dialog').getByRole('tab', { name: 'Overview', exact: true })
		).toBeVisible();
		const polled = restricted.waitForResponse((response) => new URL(response.url()).pathname === detail);
		await restricted.clock.fastForward(65_000);
		await polled;
		await restricted.clock.runFor(1_000);
		await expect(restricted.getByRole('tab', { name: 'Security', exact: true })).toHaveCount(0);
		expect(securityRequests).toEqual([]);
	} finally {
		await operator.close();
	}
});
