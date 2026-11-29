/**
 * A token for SCIM provisioning: choosing it hides the access and the
 * permissions (the server gives a SCIM token what it needs), shows the
 * SCIM address, and asks for the scope "scim"; a script token still needs
 * a permission and is no SCIM token.
 */
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';

vi.mock('$app/paths', () => ({ resolve: (p: string) => '/app' + (p || '/'), asset: (p: string) => '/' + p }));
const api = vi.hoisted(() => ({
	createApiToken: vi.fn(async (_in: Record<string, unknown>) => ({
		token: 'ndt_x',
		info: { name: 'Entra ID' }
	}))
}));
vi.mock('#lib/api/apiTokens.ts', async (orig) => ({
	...(await orig<typeof import('../../../src/lib/api/apiTokens.ts')>()),
	tokenPermissions: vi.fn(async () => ({
		held: ['user.view', 'user.create'],
		all: ['user.view', 'user.create']
	})),
	createApiToken: api.createApiToken
}));
vi.setConfig({ testTimeout: 60_000 });

afterEach(() => {
	cleanup();
	api.createApiToken.mockClear();
});

test('a SCIM token: no access or permissions to pick, the scope sent', async () => {
	const Dialog = (await import('../../../src/lib/account/ApiTokenCreateDialog.svelte')).default;
	const oncreated = vi.fn();
	const user = userEvent.setup();
	render(Dialog, { onclose: () => {}, oncreated });
	await user.type(await screen.findByLabelText(/api_tokens\.name/), 'Entra ID');
	expect(screen.getByRole('group', { name: 'api_tokens.permissions' })).toBeVisible();
	await user.click(screen.getByRole('radio', { name: /api_tokens\.scim_kind_scim/ }));
	expect(screen.queryByRole('group', { name: 'api_tokens.permissions' })).toBeNull();
	expect(screen.queryByRole('group', { name: 'api_tokens.access' })).toBeNull();
	expect(screen.getByText('api_tokens.scim_note')).toBeVisible();
	await user.click(screen.getByRole('button', { name: 'api_tokens.create_button' }));
	await vi.waitFor(() => expect(oncreated).toHaveBeenCalledWith('ndt_x', 'Entra ID'));
	expect(api.createApiToken).toHaveBeenCalledWith(
		expect.objectContaining({ name: 'Entra ID', scope: 'scim', permissions: [], read_only: false })
	);
});

test('a script token still needs a permission and has no scope', async () => {
	const Dialog = (await import('../../../src/lib/account/ApiTokenCreateDialog.svelte')).default;
	const user = userEvent.setup();
	render(Dialog, { onclose: () => {}, oncreated: () => {} });
	await user.type(await screen.findByLabelText(/api_tokens\.name/), 'script');
	await user.click(screen.getByRole('button', { name: 'api_tokens.create_button' }));
	expect(await screen.findByText('api_tokens.pick_one')).toBeVisible();
	expect(api.createApiToken).not.toHaveBeenCalled();
	await user.click(screen.getAllByRole('checkbox')[0]!);
	await user.click(screen.getByRole('button', { name: 'api_tokens.create_button' }));
	await vi.waitFor(() => expect(api.createApiToken).toHaveBeenCalledTimes(1));
	expect(api.createApiToken.mock.calls[0]?.[0]).not.toHaveProperty('scope');
});
