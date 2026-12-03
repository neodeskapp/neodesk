/**
 * A token with full access (#738): the form offers it next to chosen
 * permissions and says what it means; choosing it hides the checkboxes and
 * sends full: true; picking every permission says the token gets full
 * access; the list shows a full token as full access instead of a count.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';
import { session, type User } from '../../../src/lib/state/session.svelte.ts';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));
const api = vi.hoisted(() => ({
	createApiToken: vi.fn(async (_in: Record<string, unknown>) => ({ token: 'ndt_x', info: { name: 'ci' } })),
	listApiTokens: vi.fn(async () => [] as unknown[])
}));
vi.mock('#lib/api/apiTokens.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/apiTokens.ts')>()),
	tokenPermissions: vi.fn(async () => ({
		held: ['user.view', 'audit.view'],
		all: ['user.view', 'audit.view']
	})),
	createApiToken: api.createApiToken,
	listApiTokens: api.listApiTokens
}));
vi.setConfig({ testTimeout: 60_000 });

afterEach(() => {
	cleanup();
	api.createApiToken.mockClear();
});

test('full access: explained, no checkboxes, full sent', async () => {
	const Dialog = (await import('../../../src/lib/account/ApiTokenCreateDialog.svelte')).default;
	const oncreated = vi.fn();
	const user = userEvent.setup();
	render(Dialog, { onclose: () => {}, oncreated });
	await user.type(await screen.findByLabelText(/api_tokens\.name/), 'ci');
	expect(screen.getAllByRole('checkbox')).toHaveLength(2);
	const full = screen.getByRole('radio', { name: /api_tokens\.full_access/ });
	expect(full).not.toBeChecked();
	expect(screen.getByText('api_tokens.kind_full_hint')).toBeVisible();
	await user.click(full);
	expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
	await user.click(screen.getByRole('button', { name: 'api_tokens.create_button' }));
	await vi.waitFor(() => expect(oncreated).toHaveBeenCalledWith('ndt_x', 'ci'));
	expect(api.createApiToken).toHaveBeenCalledWith(expect.objectContaining({ full: true, permissions: [] }));
});

test('every permission picked: the form says the token gets full access', async () => {
	const Dialog = (await import('../../../src/lib/account/ApiTokenCreateDialog.svelte')).default;
	const user = userEvent.setup();
	render(Dialog, { onclose: () => {}, oncreated: () => {} });
	await user.type(await screen.findByLabelText(/api_tokens\.name/), 'ci');
	const boxes = screen.getAllByRole('checkbox');
	await user.click(boxes[0]!);
	expect(screen.queryByText('api_tokens.all_picked_full')).toBeNull();
	await user.click(boxes[1]!);
	expect(screen.getByText('api_tokens.all_picked_full')).toBeVisible();
	await user.click(screen.getByRole('button', { name: 'api_tokens.create_button' }));
	await vi.waitFor(() => expect(api.createApiToken).toHaveBeenCalledTimes(1));
	expect(api.createApiToken.mock.calls[0]?.[0]).not.toHaveProperty('full');
});

test('the list shows a full token as full access, any other with its count', async () => {
	const tok = (id: string, full: boolean) => ({
		id,
		name: id,
		hint: `ndt_${id}_…`,
		user_id: 1,
		username: 'root',
		permissions: ['audit.view'],
		read_only: true,
		allow_list: [],
		scope: '',
		state: 'active',
		created_at: '',
		expires_at: '',
		last_used_at: '',
		last_used_ip: '',
		revoked_at: '',
		revoked_by: '',
		full
	});
	api.listApiTokens.mockResolvedValueOnce([tok('wide', true), tok('narrow', false)]);
	session.user = { id: 1, username: 'root', role: 'super_admin' } as User;
	const List = (await import('../../../src/lib/account/ApiTokens.svelte')).default;
	render(List);
	const wide = (await screen.findByText('wide')).closest('tr')!;
	const narrow = screen.getByText('narrow').closest('tr')!;
	expect(wide.textContent).toContain('api_tokens.full_access');
	expect(wide.textContent).toContain('api_tokens.full_access_sub');
	expect(wide.textContent).not.toContain('api_tokens.permission_count');
	expect(narrow.textContent).toContain('api_tokens.permission_count');
	expect(narrow.textContent).not.toContain('api_tokens.full_access');
	expect(screen.getByText('api_tokens.rule_full')).toBeVisible();
	session.user = null;
});
