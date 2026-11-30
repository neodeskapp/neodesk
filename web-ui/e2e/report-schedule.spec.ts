/**
 * The Schedule section of a saved report, as the admin: while the console
 * can't send mail it is a hint and no form; with mail it sets a schedule,
 * the list of saved reports marks the report, and the schedule can be
 * removed again. The test server has no mail settings, so the answer that
 * says mail is ready is made here; saving and removing are the server's.
 * The test deletes the report it saved.
 */
import { test, expect, expectNoAxeViolations } from './fixtures.ts';
import { UI } from './roles.ts';

test.describe('report schedule', () => {
	test.use({ role: 'admin' });

	test('a saved report can be mailed on a schedule once email is set up', async ({ page }) => {
		const title = `Schedule e2e ${Date.now()}`;
		await page.goto(`${UI}/reports`);
		await page.getByRole('button', { name: 'Generate' }).first().click();
		const preview = page.locator('.preview');
		await preview.getByRole('button', { name: 'Save report' }).click();
		const dialog = page.getByRole('dialog');
		await dialog.getByRole('textbox').fill(title);
		await dialog.getByRole('button', { name: 'Save report' }).click();
		await expect(preview.getByText(`Saved as "${title}".`)).toBeVisible();

		// No mail settings: the hint, and no form
		const section = page.getByRole('region', { name: 'Schedule' });
		await expect(section.getByText('Sending reports by email needs the email settings.')).toBeVisible();
		await expect(section.getByRole('button', { name: 'Save schedule' })).toHaveCount(0);
		await expectNoAxeViolations(page);

		// With mail: the same answer, saying the console can send
		await page.route('**/api/reports/saved/*/schedule', async (route) => {
			const response = await route.fetch();
			const body: unknown = await response.json();
			await route.fulfill({ response, json: { ...(body as object), mail_ready: true } });
		});
		const row = page.locator('.page-side li', { hasText: title });
		await row.getByRole('button', { name: `Open ${title}` }).click();
		await expect(section.getByRole('checkbox', { name: 'Send this report on a schedule' })).toBeChecked();
		await expect(section.getByText('Each mail covers the last full month.')).toBeVisible();
		await section.getByLabel('How often').selectOption('weekly');
		await section.getByLabel('Day of the week').selectOption({ label: 'Friday' });
		await expect(section.getByText('Each mail covers the seven days before.')).toBeVisible();
		await section.getByLabel('Time of day').fill('06:30');

		// Nobody to mail: refused with the reason
		await section.getByRole('button', { name: 'Save schedule' }).click();
		await expect(section.getByText('Choose at least one account or add an address.')).toBeVisible();
		await section.getByRole('button', { name: 'Add an address' }).click();
		await section.getByRole('textbox', { name: 'Address 1' }).fill('board@example.com');
		await expectNoAxeViolations(page);
		await section.getByRole('button', { name: 'Save schedule' }).click();
		await expect(section.getByText('Schedule saved.')).toBeVisible();
		await expect(section.getByText(/^Next mail: /)).toBeVisible();
		await expect(section.getByText('Nothing sent yet')).toBeVisible();
		await expect(row.getByText('Scheduled')).toBeVisible();

		// It is the server's: there again when the report is opened again
		await row.getByRole('button', { name: `Open ${title}` }).click();
		await expect(section.getByLabel('How often')).toHaveValue('weekly');
		await expect(section.getByLabel('Day of the week')).toHaveValue('5');
		await expect(section.getByRole('textbox', { name: 'Address 1' })).toHaveValue('board@example.com');
		await section.getByRole('button', { name: 'Remove schedule' }).click();
		await page.getByRole('dialog').getByRole('button', { name: 'Remove schedule' }).click();
		await expect(section.getByText('Schedule removed.')).toBeVisible();
		await expect(row.getByText('Scheduled')).toHaveCount(0);
		await expect(section.getByRole('button', { name: 'Send now' })).toHaveCount(0);

		// Clean up
		await row.getByRole('button', { name: `Actions for ${title}` }).click();
		await page.getByRole('menuitem', { name: 'Delete report' }).click();
		await page.getByRole('dialog').getByRole('button', { name: 'Delete report' }).click();
		await expect(row).toHaveCount(0);
	});
});
