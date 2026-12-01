/**
 * The maintenance window sheet at phone width (390 px): a window that runs
 * once has its Start and End one under the other, and End's label keeps
 * the gap the other fields of the section have instead of touching the
 * Start field above it.
 */
import { test, expect } from './fixtures.ts';
import { UI } from './roles.ts';

test.describe('maintenance window sheet on a phone', () => {
	test.use({ role: 'admin', viewport: { width: 390, height: 844 } });

	test('start and end of a window that runs once keep their gap', async ({ page }) => {
		await page.goto(`${UI}/automation?tab=maintenance`);
		await page.getByRole('button', { name: 'New window' }).click();
		const sheet = page.locator('.maintenance-sheet');
		await sheet.getByRole('radio', { name: 'Once' }).click();
		const start = sheet.getByLabel('Start', { exact: true });
		const end = sheet.getByLabel('End', { exact: true });
		await expect(end).toBeVisible();
		const zone = sheet.getByLabel('Time zone');
		const startBox = (await start.boundingBox())!;
		const endBox = (await end.boundingBox())!;
		const zoneBox = (await zone.boundingBox())!;
		// One under the other at this width
		expect(endBox.y).toBeGreaterThan(startBox.y + startBox.height);
		// End's field sits as far below Start's as Time zone's below End's
		const gapStartEnd = endBox.y - (startBox.y + startBox.height);
		const gapEndZone = zoneBox.y - (endBox.y + endBox.height);
		expect(Math.abs(gapStartEnd - gapEndZone)).toBeLessThanOrEqual(2);
	});
});
