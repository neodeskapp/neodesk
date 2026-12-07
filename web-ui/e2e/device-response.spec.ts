/**
 * The device panel's Response section against recorded answers of the
 * response routes (console/routes/devices/response.go, the views in
 * tests/fixtures/response-views.ts): each state in its own words, the
 * isolation's confirmation with the addresses by role and the override box
 * a protected host needs, a protected host the server names only at the
 * request, Withdraw with the action's name, the codes of ended actions in
 * words, and the message form that asks first.
 */
import type { Page, Route } from '@playwright/test';
import { RESPONSE_VIEWS, responseAction, responseView } from '../tests/fixtures/response-views.ts';
import { expect, expectNoAxeViolations, test } from './fixtures.ts';
import { UI } from './roles.ts';

const device = '900100001';
const path = `/api/devices/${device}/response`;

/** Answers the section's routes: the view as set, and records what is sent */
async function answer(page: Page, view: object) {
	const state = {
		view,
		sent: [] as Record<string, unknown>[],
		cancelled: [] as string[],
		refuse: [] as object[]
	};
	await page.route(
		(url) => url.pathname === path || url.pathname.startsWith(`${path}/`),
		async (route: Route) => {
			const request = route.request();
			const url = new URL(request.url());
			if (request.method() === 'GET') return route.fulfill({ json: state.view });
			if (url.pathname.endsWith('/cancel')) {
				state.cancelled.push(url.pathname.split('/').at(-2) ?? '');
				return route.fulfill({ json: { action: responseAction('lock_screen', 'withdrawn') } });
			}
			state.sent.push(request.postDataJSON() as Record<string, unknown>);
			const refusal = state.refuse.shift();
			if (refusal) return route.fulfill({ status: 409, json: refusal });
			return route.fulfill({ status: 202, json: { action: responseAction('lock_screen', 'pending') } });
		}
	);
	return state;
}

async function openSection(page: Page) {
	await page.goto(`${UI}/devices?open=${device}`);
	const panel = page.getByRole('dialog');
	await panel.getByRole('tab', { name: 'Actions', exact: true }).click();
	const section = panel.locator('section', {
		has: page.getByRole('heading', { name: 'Response', exact: true })
	});
	await expect(section).toBeVisible();
	return section;
}

test('shows each state of the block and the isolation in its own words', async ({ page }) => {
	// One panel load per view, seven in all
	test.setTimeout(90_000);
	const routes = await answer(page, RESPONSE_VIEWS.pending);
	const views: [object, RegExp[]][] = [
		[RESPONSE_VIEWS.pending, [/Isolation sent; the device hasn't confirmed it yet\./]],
		[
			RESPONSE_VIEWS.isolated,
			[
				/Isolated from the network by e2e_super_admin/,
				/The device enforces the block too\./,
				/The isolation ends by itself at/
			]
		],
		[RESPONSE_VIEWS.outOfDate, [/list of allowed addresses is out of date/]],
		[RESPONSE_VIEWS.rolledBack, [/may have rolled back/]],
		[RESPONSE_VIEWS.otherOrg, [/by another organization/]],
		[RESPONSE_VIEWS.released, [/An administrator on the device released the isolation\./]],
		[RESPONSE_VIEWS.blockedUnreported, [/hasn't reported the block yet/, /found on the device/]]
	];
	for (const [view, texts] of views) {
		routes.view = view;
		const section = await openSection(page);
		for (const text of texts) await expect(section).toContainText(text);
	}
	await expectNoAxeViolations(page, '[role="dialog"]');
});

test('asks with the addresses by role, and needs the box for a protected host', async ({ page }) => {
	const routes = await answer(page, RESPONSE_VIEWS.protectedHost);
	const section = await openSection(page);
	await section.getByRole('button', { name: 'Isolate from the network' }).click();
	const ask = page.getByRole('dialog', { name: /Isolate .* from the network\?/ });
	await expect(ask.getByRole('listitem')).toHaveText([
		'API: desk.example.com (443/tcp)',
		'ID server: id.example.com (21116/tcp, 21116/udp)',
		'Relay: relay.example.com (21117/tcp)',
		'Wazuh manager: wazuh.example.com (1514/tcp)'
	]);
	await expect(ask).toContainText('Tick the box to isolate it anyway.');
	const confirm = ask.getByRole('button', { name: 'Isolate from the network' });
	await expect(confirm).toBeDisabled();
	await ask.getByRole('checkbox').check();
	await confirm.click();
	await expect.poll(() => routes.sent).toEqual([{ action: 'isolate', override_protected: true }]);
});

// The server's 409 is the case under test
test.describe('a protected host the server names only at the request', () => {
	test.use({ allowProblems: [/409/] });

	test('asks again with its reasons and the override', async ({ page }) => {
		const routes = await answer(page, responseView());
		routes.refuse.push({ error: 'protected_host', reasons: ['neodesk_server'] });
		const section = await openSection(page);
		await section.getByRole('button', { name: 'Isolate from the network' }).click();
		await page
			.getByRole('dialog', { name: /Isolate/ })
			.getByRole('button', { name: 'Isolate from the network' })
			.click();
		const again = page.getByRole('dialog', { name: /Isolate/ });
		await expect(again.getByRole('checkbox')).toBeVisible();
		await expect(again).toContainText('it runs this NeoDesk server');
		await again.getByRole('checkbox').check();
		await again.getByRole('button', { name: 'Isolate from the network' }).click();
		await expect
			.poll(() => routes.sent)
			.toEqual([{ action: 'isolate' }, { action: 'isolate', override_protected: true }]);
	});
});

test('withdraws an open action by its name, says why others ended, and asks before a message', async ({
	page
}) => {
	const routes = await answer(page, RESPONSE_VIEWS.withActions);
	const section = await openSection(page);
	await expect(section).toContainText('Nobody is signed in on the device.');
	await expect(section).toContainText('The session service did not answer');
	await section.getByRole('button', { name: 'Withdraw Lock screen' }).click();
	await expect.poll(() => routes.cancelled).toEqual(['lock_screen'.padEnd(32, '0')]);

	await section.getByRole('button', { name: 'Send message' }).click();
	await section.getByLabel('Title').fill('Patch night');
	await section.getByLabel('Message to the user').fill('Please save your work.');
	await section.locator('form').getByRole('button', { name: 'Send message' }).click();
	const ask = page.getByRole('dialog', { name: /Send this message to/ });
	await expect(ask).toBeVisible();
	expect(routes.sent).toEqual([]);
	await ask.getByRole('button', { name: 'Send message' }).click();
	await expect
		.poll(() => routes.sent)
		.toEqual([{ action: 'message', title: 'Patch night', text: 'Please save your work.' }]);
});
