import type { APIResponse, Page } from '@playwright/test';
import { expect, expectNoAxeViolations, safeRequestFetch, test } from './fixtures.ts';
import { UI } from './roles.ts';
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
	const credentials = { api_user: 'office-reader', api_password: 'fixture-password', ca_certs: sink.cert };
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
		/^Request timed out\n    - Accept: application\/json$/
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
			api_url: 'https://wazuh.example.com:55000',
			api_user: 'fixture',
			api_password: 'fixture-password'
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
