import type { APIResponse, Page } from '@playwright/test';
import { expect, expectNoAxeViolations, test } from './fixtures.ts';
import { UI } from './roles.ts';
import { ownAddresses } from './sinks.ts';
import { wazuhFixture } from './wazuh-fixture.ts';

const base = '/api/integrations/wazuh/connections';

async function api(page: Page) {
	const boot = await page.request.get('/api/console/bootstrap', { headers: { Accept: 'application/json' } });
	const { csrfToken } = (await boot.json()) as { csrfToken: string };
	const headers = { Accept: 'application/json', 'X-CSRF-Token': csrfToken };
	return (method: string, url: string, data?: object) => page.request.fetch(url, { method, headers, data });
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
		const response = await page.request.get(base, { headers: { Accept: 'application/json' } });
		expect(response.status()).toBe(403);
	});
});
