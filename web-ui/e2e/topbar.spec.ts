import type { Page } from '@playwright/test';
import { test, expect } from './fixtures.ts';
import { UI } from './roles.ts';

/**
 * The top bar and the rail (the shared UI kit's frame): search, the
 * notifications and Quick support at the top, Help and the account at the
 * bottom of the rail. Theme, language and accessibility are in the account
 * menu under Preferences, where the theme of this browser is a choice too.
 * Between phone and desktop the rail and the entry list stay; on a phone
 * the top bar names the entry and opens the entry list as a sheet, with
 * Help at its end, and the areas are the bottom bar.
 */

const bar = (page: Page) => page.locator('.topbar');
const phoneBar = (page: Page) => page.locator('.phone-topbar');
const rail = (page: Page) => page.locator('.rail');

/** The names of the visible buttons of a top bar, in order */
const buttons = (page: Page) => names(bar(page).locator('button'));
const phoneButtons = (page: Page) => names(phoneBar(page).locator('button'));
async function names(list: ReturnType<Page['locator']>): Promise<string[]> {
	return list.evaluateAll((list) =>
		list
			.filter((b) => b.getClientRects().length > 0 && getComputedStyle(b).visibility !== 'hidden')
			.map((b) => (b.getAttribute('aria-label') || b.textContent || '').replace(/\s+/g, ' ').trim())
	);
}

test.use({ role: 'super_admin' });

test.describe('on a wide screen', () => {
	test.use({ viewport: { width: 1440, height: 900 }, hasTouch: false });

	test('search, notifications and Quick support with its name; Help and the account on the rail', async ({
		page
	}) => {
		await page.goto(`${UI}/devices`);
		await expect(bar(page).locator('.search-trigger')).toBeVisible();
		const names = await buttons(page);
		for (const gone of ['Refresh', 'Accessibility', 'Language', 'Open menu', 'More', 'Help'])
			expect(
				names.some((n) => n.startsWith(gone)),
				gone
			).toBe(false);
		expect(names.some((n) => n.startsWith('Theme'))).toBe(false);
		await expect(bar(page).getByRole('button', { name: /^Notifications/ })).toBeVisible();
		await expect(bar(page).getByRole('button', { name: 'Quick support' })).toHaveText(/Quick support/);
		// No breadcrumb: the rail, the entry list and the title say where you are
		await expect(page.locator('.shell-breadcrumb')).toHaveCount(0);
		// The account is the rail's last button, Help right above it
		const last = rail(page).locator('button').last();
		await expect(last).toHaveAttribute('aria-haspopup', 'menu');
		await expect(last).toHaveAccessibleName(/e2e_super_admin/);
		await expect(rail(page).getByRole('button', { name: 'Help', exact: true })).toBeVisible();
		// The entry list keeps "Powered by NeoDesk" with the version
		await expect(page.locator('.area-nav').getByRole('link', { name: 'Powered by NeoDesk' })).toBeVisible();
	});

	test('Help: documentation, Discord, GitHub, keyboard shortcuts and platform support', async ({ page }) => {
		await page.goto(`${UI}/devices`);
		await rail(page).getByRole('button', { name: 'Help', exact: true }).click();
		const panel = page.locator('.help-panel');
		for (const name of ['Documentation', 'Community on Discord', 'GitHub repository'])
			await expect(panel.getByRole('link', { name })).toBeVisible();
		await expect(panel.getByRole('link', { name: 'Platform support' })).toHaveAttribute(
			'href',
			/\/cross-platform$/
		);
		await panel.getByRole('button', { name: 'Keyboard shortcuts' }).click();
		const dialog = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
		await expect(dialog).toContainText('Ctrl K');
		await page.keyboard.press('Escape');
		await expect(dialog).toHaveCount(0);
		// Platform support is reference: it is not in the menu
		await expect(page.locator('.area-nav a[href$="/cross-platform"]')).toHaveCount(0);
	});

	test('the account menu sets theme, language and accessibility, without a link into Settings', async ({
		page
	}) => {
		await page.goto(`${UI}/devices`);
		const account = rail(page).locator('button').last();
		await account.click();
		const menu = page.getByRole('menu', { name: 'Account' });
		await menu.getByRole('menuitemradio', { name: 'Dark' }).click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
		await account.click();
		await menu.getByRole('menuitemradio', { name: 'Console default' }).click();
		await account.click();
		await menu.getByRole('menuitem', { name: /^Language/ }).click();
		await expect(
			page.getByRole('menu', { name: 'Language' }).getByRole('menuitemradio', { name: 'Deutsch' })
		).toBeVisible();
		await page.keyboard.press('Escape');
		await account.click();
		await menu.getByRole('menuitem', { name: /^Accessibility/ }).click();
		await expect(page.getByRole('dialog', { name: 'Accessibility' })).toBeVisible();
		await page.keyboard.press('Escape');
		await account.click();
		await expect(menu.getByRole('menuitem', { name: 'Appearance' })).toHaveCount(0);
	});
});

test.describe('between phone and desktop', () => {
	test('900 px: the rail and the entry list stay, Help docks no more', async ({ page }) => {
		await page.setViewportSize({ width: 900, height: 900 });
		await page.goto(`${UI}/devices`);
		await expect(rail(page)).toBeVisible();
		await expect(page.locator('.area-nav')).toBeInViewport();
		await expect(bar(page).getByRole('button', { name: 'Quick support' })).toBeVisible();
		await expect(page.locator('.area-nav').getByRole('link', { name: 'Devices' })).toHaveAttribute(
			'aria-current',
			'page'
		);
		await rail(page).getByRole('button', { name: 'Help', exact: true }).click();
		await expect(page.getByRole('dialog', { name: 'Help' })).toBeVisible();
	});
});

test.describe('on a phone', () => {
	test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

	test('the entry, Quick support, notifications, search and the account; no second row', async ({ page }) => {
		await page.goto(`${UI}/devices`);
		await expect(phoneBar(page).locator('.phone-menu-trigger')).toContainText('Devices');
		const names = await phoneButtons(page);
		for (const gone of ['More', 'Open menu', 'Help'])
			expect(
				names.some((n) => n === gone),
				`${gone} in the top bar`
			).toBe(false);
		await expect(phoneBar(page).getByRole('button', { name: 'Quick support' })).toBeVisible();
		await expect(phoneBar(page).getByRole('button', { name: /^Notifications/ })).toBeVisible();
		await expect(phoneBar(page).locator('button').last()).toHaveAttribute('aria-haspopup', 'menu');
		// The areas are the bottom bar
		for (const area of ['Support', 'Manage', 'Settings'])
			await expect(
				page.locator('.phone-bottom-rail').getByRole('link', { name: area, exact: true })
			).toBeVisible();
		await expect(page.locator('.phone-bottom-rail').getByRole('link')).toHaveCount(3);
		const width = await page.evaluate(() => document.documentElement.scrollWidth);
		expect(width).toBeLessThanOrEqual(390);
	});

	test('the entry button opens the entry list as a sheet with Help at its end', async ({ page }) => {
		await page.goto(`${UI}/devices`);
		await phoneBar(page).locator('.phone-menu-trigger').click();
		const sheet = page.getByRole('dialog', { name: 'Support' });
		await expect(sheet).toBeVisible();
		await expect(sheet.getByRole('link', { name: 'Devices' })).toHaveAttribute('aria-current', 'page');
		const help = sheet.getByRole('button', { name: 'Help', exact: true });
		await expect(help).toBeVisible();
		await help.click();
		await expect(page.getByRole('dialog', { name: 'Help' })).toBeVisible();
	});
});
