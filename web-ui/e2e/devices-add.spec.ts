import { test, expect } from './fixtures.ts';
import { UI } from './roles.ts';

/**
 * Devices › Add computers (/devices/add): every way a computer gets in,
 * as tabs for the accounts that may use them; the old pages lead to their
 * tab, Enter a pairing code opens its dialog there, and the sidebar has
 * one entry instead of five.
 */

const tabs = (page: import('@playwright/test').Page) => page.getByRole('tablist').getByRole('tab');

test.describe('as a super admin', () => {
	test.use({ role: 'super_admin' });

	test('one entry under Devices, seven tabs, the Add a computer button stays on All devices', async ({
		page
	}) => {
		await page.goto(`${UI}/devices`);
		const nav = page.locator('.shell-sidebar');
		await expect(nav.getByRole('link', { name: 'Add computers' })).toHaveAttribute('href', /\/devices\/add$/);
		for (const gone of ['/keys', '/tokens', '/pairing', '/agents', '/?activateAgent=1'])
			await expect(nav.locator(`a[href$="${gone}"]`), gone).toHaveCount(0);
		await expect(page.locator('main').getByRole('button', { name: 'Add a computer' })).toBeVisible();

		await nav.getByRole('link', { name: 'Add computers' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Add computers' })).toBeVisible();
		await expect(tabs(page)).toHaveText([
			'Invites and install links',
			'Device tokens',
			'Pairing codes',
			'NeoDesk Companion',
			'Silent install',
			'Server',
			'Manual setup'
		]);
		await tabs(page).filter({ hasText: 'Device tokens' }).click();
		await expect(page).toHaveURL(/\/devices\/add\?tab=tokens$/);
		await expect(page.locator('.tokens-page')).toBeVisible();
	});

	test('Server: an invite link gives the join command with the shell account', async ({ page }) => {
		await page.goto(`${UI}/devices/add?tab=server`);
		await expect(page.getByRole('heading', { name: 'Install NeoDesk Headless' })).toBeVisible();
		await page.getByLabel('Account').fill('ops user');
		await expect(page.getByText('Type an account name such as ops, without spaces.')).toBeVisible();
		await page.getByLabel('Account').fill('ops');
		await page.getByRole('button', { name: 'Make an invite link' }).click();
		const join = page.locator('pre, code').filter({ hasText: 'neodesk --join' }).first();
		await expect(join).toContainText(/sudo neodesk --join \S+\/join\/\S+ --shell-user ops/);
		await expect(page.locator('pre, code').filter({ hasText: 'neodesk --enroll' }).first()).toContainText(
			'--shell-user ops'
		);
	});

	test('Silent install: the command appears once a token is entered', async ({ page }) => {
		await page.goto(`${UI}/devices/add?tab=silent-install`);
		await expect(page.locator('.silent-install-page')).toBeVisible();
		await expect(page.locator('.silent-install-props')).toContainText('SERVER');
		await page.locator('.silent-install-token').fill('0123456789abcdef0123456789abcdef');
		await expect(page.locator('.silent-install-props')).toContainText('TOKEN');
	});

	test('the old addresses open their tab', async ({ page }) => {
		for (const [from, tab, body] of [
			['/keys', 'manual', '.keys-page'],
			['/tokens', 'tokens', '.tokens-page'],
			['/pairing', 'pairing', '.pairing-page'],
			['/agents', 'companion', '.companion-page'],
			['/generator', 'companion', '.companion-page'],
			['/devices/add?tab=agents', 'companion', '.companion-page'],
			['/devices/add?tab=receiver', 'silent-install', '.silent-install-page']
		] as const) {
			await page.goto(`${UI}${from}`);
			await expect(page, from).toHaveURL(new RegExp(`/devices/add\\?tab=${tab}$`));
			await expect(page.locator(body), from).toBeVisible();
		}
	});

	test('Enter a pairing code opens Pair with code on the Pairing codes tab', async ({ page }) => {
		await page.goto(`${UI}/?activateAgent=1`);
		await expect(page).toHaveURL(/\/devices\/add\?tab=pairing/);
		await expect(page.getByRole('dialog', { name: 'Pairing code' })).toBeVisible();
		await expect(tabs(page).filter({ hasText: 'Pairing codes' })).toHaveAttribute('aria-selected', 'true');
	});
});

// Add computers is for the accounts that let computers join: a viewer and
// a technician get the no-access page and no tab, whichever tab is asked for
for (const role of ['viewer', 'operator'] as const) {
	test.describe(`as ${role === 'viewer' ? 'a viewer' : 'a technician'}`, () => {
		test.use({ role });

		test('no tab, also when one is asked for', async ({ page }) => {
			for (const tab of ['tokens', 'manual']) {
				await page.goto(`${UI}/devices/add?tab=${tab}`);
				await expect(page.locator('.no-access')).toBeVisible();
				await expect(tabs(page)).toHaveCount(0);
				await expect(page.locator('.keys-page')).toHaveCount(0);
			}
		});
	});
}
