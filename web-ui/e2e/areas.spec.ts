import type { Page } from '@playwright/test';
import { test, expect } from './fixtures.ts';
import { UI } from './roles.ts';

/**
 * The rail and the bottom bar follow the areas an account has: with one
 * area no area buttons and no bottom bar, and then the bar takes no room
 * either (Chat runs down to the screen's edge, a save bar sits on it);
 * with two areas both, with the entry list of the open area complete.
 */

interface Area {
	id: string;
	text: string;
	entries: { text: string }[];
}

/** Keep only the first n areas of the navigation the server sends this account */
async function areas(page: Page, n: number): Promise<Area[]> {
	let kept: Area[] = [];
	await page.route(/\/api\/console\/bootstrap(\?|$)/, async (route) => {
		const response = await route.fetch();
		const body = await response.json();
		const boot = body.data ?? body;
		kept = (boot.nav as Area[]).slice(0, n);
		boot.nav = kept;
		await route.fulfill({ response, json: body });
	});
	await page.goto(`${UI}/`);
	await expect(page.locator('#main-content').getByRole('heading', { level: 1 })).toBeVisible();
	expect(kept).toHaveLength(n);
	return kept;
}

test.use({ role: 'super_admin' });

test.describe('one area', () => {
	test('no area buttons on the rail; the entry list holds every entry', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		const [support] = await areas(page, 1);
		await expect(page.locator('.shell-rail .rail-areas')).toHaveCount(0);
		await expect(
			page.locator('.shell-rail').getByRole('button', { name: 'Help', exact: true })
		).toBeVisible();
		await expect(page.locator('.shell-sidebar .area-list').getByRole('link')).toHaveText(
			support!.entries.map((e) => new RegExp(`^${e.text}`))
		);
	});

	test.describe('on a phone', () => {
		test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

		test('no bottom bar, and Chat runs down to the edge of the screen', async ({ page }) => {
			await areas(page, 1);
			await expect(page.locator('.bottom-nav')).toHaveCount(0);
			await page.goto(`${UI}/chat`);
			const chat = page.locator('.chat-page');
			await expect(chat).toBeVisible();
			const bottom = await chat.evaluate((el) => el.getBoundingClientRect().bottom);
			expect(Math.abs(bottom - 844), 'gap under the chat').toBeLessThanOrEqual(2);
		});

		test('a save bar on Your account sits on the edge of the screen', async ({ page }) => {
			await areas(page, 1);
			await page.goto(`${UI}/account`);
			await page.locator('input[type="password"]').first().fill('not-saved-1');
			const bar = page.locator('.save-bar').first();
			await expect(bar).toBeVisible();
			const bottom = await bar.evaluate((el) => el.getBoundingClientRect().bottom);
			expect(Math.abs(bottom - 844), 'gap under the save bar').toBeLessThanOrEqual(2);
		});
	});
});

test.describe('two areas', () => {
	test('two area buttons on the rail, the open one marked', async ({ page }) => {
		await page.setViewportSize({ width: 1440, height: 900 });
		const kept = await areas(page, 2);
		const buttons = page.locator('.shell-rail .rail-areas').getByRole('link');
		await expect(buttons).toHaveText(kept.map((a) => new RegExp(`${a.text}$`)));
		await expect(buttons.first()).toHaveAttribute('aria-current', 'true');
		await buttons.nth(1).click();
		await expect(buttons.nth(1)).toHaveAttribute('aria-current', 'true');
		await expect(page.locator('.shell-sidebar .area-list').getByRole('link')).toHaveText(
			kept[1]!.entries.map((e) => new RegExp(`^${e.text}`))
		);
	});

	test.describe('on a phone', () => {
		test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

		test('a bottom bar with the two areas, and the bar keeps its room', async ({ page }) => {
			const kept = await areas(page, 2);
			const bar = page.locator('.bottom-nav');
			await expect(bar.getByRole('link')).toHaveCount(2);
			for (const a of kept) await expect(bar.getByRole('link', { name: a.text, exact: true })).toBeVisible();
			await page.goto(`${UI}/chat`);
			const chat = await page.locator('.chat-page').evaluate((el) => el.getBoundingClientRect().bottom);
			const top = await bar.evaluate((el) => el.getBoundingClientRect().top);
			expect(Math.abs(chat - top), 'the chat ends at the bottom bar').toBeLessThanOrEqual(2);
		});
	});
});
