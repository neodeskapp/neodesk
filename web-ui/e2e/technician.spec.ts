/**
 * The default technician (operator): the server's menu holds the support
 * pages and nothing else, each support page loads without a refused call
 * (the fixture fails on any HTTP error), and every page the role lost
 * shows the no-access page, also when its address is typed (console menus
 * M8, M9). The viewer gets no Settings tab and no IoT devices.
 */
import type { Page } from '@playwright/test';
import { test, expect, expectNoAxeViolations } from './fixtures.ts';
import { UI } from './roles.ts';

const SUPPORT_MENU = [
	'dashboard',
	'devices',
	'remote',
	'sites',
	'address-books',
	'help-requests',
	'quick-support-feedback',
	'tickets',
	'chat',
	'toolkit'
];

const SUPPORT_PAGES = [
	'/',
	'/devices',
	'/address-books',
	'/sites',
	'/remote/sessions',
	'/help-requests',
	'/help-requests/feedback',
	'/tickets',
	'/chat',
	'/toolkit',
	'/account'
];

const LOST_PAGES = [
	'/users',
	'/organizations',
	'/inventory',
	'/network',
	'/security-audit',
	'/security-checks',
	'/activity',
	'/reports',
	'/billing',
	'/fleet',
	'/cdap',
	'/cdap-studio',
	'/devices/add',
	'/settings',
	'/settings?tab=branding',
	'/settings?tab=brand',
	'/settings?tab=device-fields',
	'/settings?tab=recordings'
];

async function menu(page: Page): Promise<string[]> {
	return page.evaluate(async () => {
		const r = await fetch('/api/console/bootstrap', {
			credentials: 'same-origin',
			headers: { Accept: 'application/json' }
		});
		const b = (await r.json()) as { nav: { pages: { page: string }[] }[] };
		return b.nav.flatMap((s) => s.pages.map((p) => p.page));
	});
}

/** Waits for the page's own requests: no loading line is left */
async function settled(page: Page): Promise<void> {
	await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 20_000 });
	await expect(page.locator('main [role="status"]', { hasText: /^Loading/ })).toHaveCount(0, {
		timeout: 20_000
	});
	await page.waitForTimeout(500);
}

test.describe('the technician', () => {
	test.use({ role: 'operator' });

	test('the menu holds the support pages only', async ({ page }) => {
		await page.goto(`${UI}/`);
		await settled(page);
		expect(await menu(page)).toEqual(SUPPORT_MENU);
	});

	test('the support pages load without a refused call', async ({ page }) => {
		// Slow on a busy machine: eleven pages and a device panel
		test.slow();
		const refused: string[] = [];
		page.on('response', (r) => {
			if (r.status() === 401 || r.status() === 403)
				refused.push(`${r.status()} ${r.request().method()} ${r.url()}`);
		});
		for (const path of SUPPORT_PAGES) {
			await page.goto(`${UI}${path}`);
			await settled(page);
			await expect(page.locator('.no-access')).toHaveCount(0);
			if (path === '/devices') {
				// The device panel and its tabs make their own calls
				const row = page.locator('tbody .row-open').first();
				if (await row.count()) {
					await row.click();
					const panel = page.getByRole('dialog');
					await expect(panel).toBeVisible();
					for (const tab of await panel.getByRole('tab').all()) {
						await tab.click();
						await page.waitForTimeout(300);
					}
					await page.keyboard.press('Escape');
				}
			}
		}
		expect(refused).toEqual([]);
	});

	for (const path of LOST_PAGES) {
		test(`${path} is no page of the technician's`, async ({ page }) => {
			await page.goto(`${UI}${path}`);
			await expect(page.locator('.no-access')).toBeVisible({ timeout: 20_000 });
			await expectNoAxeViolations(page);
		});
	}
});

test.describe('the viewer', () => {
	test.use({ role: 'viewer' });

	test('no Settings tab, no IoT devices and no Add computers', async ({ page }) => {
		await page.goto(`${UI}/`);
		await settled(page);
		const pages = await menu(page);
		expect(
			pages.filter(
				(p) => p.startsWith('settings:') || p === 'cdap' || p === 'cdap-studio' || p === 'devices-add'
			)
		).toEqual([]);
		for (const kept of ['inventory', 'network', 'security-audit', 'reports']) expect(pages).toContain(kept);
		for (const path of ['/settings', '/cdap', '/devices/add']) {
			await page.goto(`${UI}${path}`);
			await expect(page.locator('.no-access')).toBeVisible({ timeout: 20_000 });
		}
	});
});
