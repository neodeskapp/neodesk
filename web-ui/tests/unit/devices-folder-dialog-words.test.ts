/**
 * The folder dialog talks about the folder, not a device group, and its
 * labels are translated; the group sheet's "Added by hand" choice doesn't
 * read like a switch.
 */
import fs from 'node:fs';
import path from 'node:path';
import { render, screen, within } from '@testing-library/svelte';
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest';
import { setStrings } from '../../src/lib/i18n/i18n.svelte.ts';
import { session } from '../../src/lib/state/session.svelte.ts';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));
vi.mock('#lib/api/users.ts', async (orig) => ({
	...(await orig<typeof import('../../src/lib/api/users.ts')>()),
	listUserGroups: vi.fn(async () => [])
}));
vi.setConfig({ testTimeout: 60_000 });

const langDir = path.resolve(__dirname, '../../../neodesk-server/console/static/files/lang');
type Strings = Record<string, Record<string, string>>;
const strings = (code: string): Strings =>
	JSON.parse(fs.readFileSync(path.join(langDir, `${code}.json`), 'utf8'));
const codes = fs
	.readdirSync(langDir)
	.filter((f) => f.endsWith('.json'))
	.map((f) => f.slice(0, -5));

describe('the folder dialog', () => {
	beforeAll(() => {
		setStrings('en', 'ltr', strings('en') as never);
		// Only an account that edits people sets who sees a folder
		session.permissions = ['device.edit', 'user.edit'];
	});
	afterAll(() => {
		setStrings('en', 'ltr', {} as never);
		session.permissions = [];
	});

	test('its hints are about the folder', async () => {
		const FolderDialog = (await import('../../src/routes/(console)/devices/FolderDialog.svelte')).default;
		render(FolderDialog, { folder: null, onclose: () => {}, onsaved: () => {} });
		const dialog = await screen.findByRole('dialog');
		await screen.findByText('Users in the selected user groups can access this folder.');
		expect(dialog).toHaveTextContent(
			'Leave empty to keep the folder visible to everyone with device permissions.'
		);
		expect(dialog).toHaveTextContent('Users in the selected user groups can access this folder.');
		expect(dialog.textContent).not.toMatch(/\bgroup visible|device group\b/);
	});

	test('its colours are named by colour for screen readers, not by hex code', async () => {
		const FolderDialog = (await import('../../src/routes/(console)/devices/FolderDialog.svelte')).default;
		render(FolderDialog, { folder: null, onclose: () => {}, onsaved: () => {} });
		const colours = within(await screen.findByRole('radiogroup', { name: 'Color' }));
		expect(colours.getAllByRole('radio').map((r) => r.getAttribute('aria-label'))).toEqual([
			'Indigo',
			'Green',
			'Amber',
			'Red',
			'Violet',
			'Cyan',
			'Pink',
			'Gray'
		]);
		expect(colours.getByRole('radio', { name: 'Indigo' })).toBeChecked();
	});
});

describe('the folder and group words in every language', () => {
	const en = strings('en');
	test.each(codes.filter((c) => c !== 'en'))('%s', (code) => {
		const s = strings(code);
		// The dialog's labels were left in English in most languages
		expect(s.folders!.name).not.toBe('Folder Name');
		expect(s.folders!.name).not.toBe(en.folders!.name);
		if (code !== 'es') expect(s.folders!.color).not.toBe(en.folders!.color);
		expect(s.folders!.not_found).not.toBe(en.devices!.not_found);
		expect(s.folders!.allowed_users_hint).not.toBe(en.folders!.allowed_users_hint);
		expect(s.folders!.allowed_user_groups_hint).not.toBe(en.folders!.allowed_user_groups_hint);
	});

	test('"Added by hand" is a choice, not a switch that is off', () => {
		expect(en.devices!.dynamic_group_off_hint).not.toMatch(/^When off/);
		expect(strings('de').devices!.dynamic_group_off_hint).not.toMatch(/^Wenn aus/);
	});
});
