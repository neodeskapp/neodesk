/**
 * USB and drive access saves a device's rules on the server and shows them
 * again when the device is opened later (#384). The rule is put back as it
 * was at the end, so the rules pages' run sees the device unchanged.
 */
import { test, expect, expectNoAxeViolations } from './fixtures.ts';
import { UI } from './roles.ts';

const waitData = expect.configure({ timeout: 30_000 });

test.use({ role: 'admin' });

test('a saved USB rule is there when the device is opened again', async ({ page }) => {
	await page.goto(`${UI}/resource-control`);
	const rows = page.locator('tbody tr[data-key]');
	await waitData(rows.first()).toBeVisible();
	const row = rows.last();
	const sheet = page.getByRole('dialog');

	async function open() {
		await row.locator('td').nth(1).click();
		await expect(sheet).toBeVisible();
		await waitData(sheet.locator('h3.form-section-title')).toHaveCount(5);
		return sheet.getByLabel('USB storage', { exact: true });
	}
	async function save(value: string) {
		const policy = await open();
		await policy.selectOption(value);
		await sheet.getByRole('button', { name: 'Save rules' }).click();
		await waitData(sheet.getByText('Saved', { exact: true })).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(sheet).toBeHidden();
	}

	const before = await (await open()).inputValue();
	await page.keyboard.press('Escape');
	await expect(sheet).toBeHidden();
	const other = before === 'blocked' ? 'allowed' : 'blocked';
	await save(other);

	await page.reload();
	await waitData(rows.first()).toBeVisible();
	await expect(await open()).toHaveValue(other);
	await expectNoAxeViolations(page);
	await page.keyboard.press('Escape');
	await expect(sheet).toBeHidden();

	await save(before);
});

test('the default rules are saved and a device without its own rule follows them (#482)', async ({
	page
}) => {
	await page.goto(`${UI}/resource-control`);
	const rows = page.locator('tbody tr[data-key]');
	await waitData(rows.first()).toBeVisible();
	const sheet = page.getByRole('dialog');
	const fromDefault = sheet.getByText('From the default rules.', { exact: false });

	async function openDefault() {
		await page.getByRole('button', { name: 'Default rules', exact: true }).click();
		await expect(sheet).toBeVisible();
		await waitData(sheet.locator('h3.form-section-title')).toHaveCount(5);
		return sheet.getByRole('combobox', { name: 'Optical drives', exact: true });
	}
	async function close() {
		await page.keyboard.press('Escape');
		await expect(sheet).toBeHidden();
	}
	async function saveDefault(value: string) {
		await (await openDefault()).selectOption(value);
		await sheet.getByRole('button', { name: 'Save rules' }).click();
		await waitData(sheet.getByText('Saved', { exact: true })).toBeVisible();
		await close();
	}

	const before = await (await openDefault()).inputValue();
	await close();
	await saveDefault(before === 'blocked' ? 'allowed' : 'blocked');

	await page.reload();
	await waitData(rows.first()).toBeVisible();
	await expect(await openDefault()).toHaveValue(before === 'blocked' ? 'allowed' : 'blocked');
	await expectNoAxeViolations(page);
	await close();

	// The first device has no optical rule of its own in the demo data
	await rows.first().locator('td').nth(1).click();
	await waitData(sheet.locator('h3.form-section-title')).toHaveCount(5);
	await expect(sheet.getByRole('combobox', { name: 'Optical drives', exact: true })).toHaveValue(
		before === 'blocked' ? 'allowed' : 'blocked'
	);
	await expect(fromDefault.first()).toBeVisible();
	await close();

	await saveDefault(before);
});
