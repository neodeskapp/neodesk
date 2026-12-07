/**
 * Devices › Add computers (/devices/add): which tabs an account gets and
 * which one ?tab= opens.
 */
import { describe, expect, test } from 'vitest';
import { ADD_TABS, addTabs, pickAddTab } from '../../../src/lib/devices-area/add-computers.ts';

const can = (list: string[]) => (p: string) => list.includes(p);

describe('the tabs of Add computers', () => {
	test('in their order: invites, device tokens, pairing codes, NeoDesk Companion, silent install, server, manual setup', () => {
		expect([...ADD_TABS]).toEqual([
			'invites',
			'tokens',
			'pairing',
			'companion',
			'silent-install',
			'server',
			'manual'
		]);
	});

	test('each tab asks what its page asked before', () => {
		const all = addTabs({ can: () => true, role: 'super_admin' });
		expect(all).toEqual(['invites', 'tokens', 'pairing', 'companion', 'silent-install', 'server', 'manual']);
		// An operator who approves joins: invites, pairing codes and a server's invite, no tokens, no Companion (admin roles)
		expect(addTabs({ can: can(['enrollment.approve']), role: 'operator' })).toEqual([
			'invites',
			'pairing',
			'server',
			'manual'
		]);
		expect(addTabs({ can: can(['enrollment.manage']), role: 'admin' })).toEqual([
			'tokens',
			'companion',
			'silent-install',
			'manual'
		]);
		// The silent install's download names a device token: enrollment.manage, any role
		expect(addTabs({ can: can(['enrollment.manage']), role: 'operator' })).toEqual([
			'tokens',
			'silent-install',
			'manual'
		]);
		// Without enrollment permissions (and not an admin), no Add computers tab opens
		expect(addTabs({ can: can([]), role: 'viewer' })).toEqual([]);
		expect(addTabs({ can: can(['device.view', 'device.connect', 'device.edit']), role: 'operator' })).toEqual([]);
	});

	test('?tab= opens a tab the account has; anything else opens the first one', () => {
		const tabs = addTabs({ can: can(['enrollment.approve']), role: 'operator' });
		expect(pickAddTab('pairing', tabs)).toBe('pairing');
		expect(pickAddTab('PAIRING', tabs)).toBe('pairing');
		expect(pickAddTab('tokens', tabs)).toBe('invites');
		expect(pickAddTab(null, tabs)).toBe('invites');
		expect(pickAddTab('companion', ['manual'])).toBe('manual');
	});

	test('the tab ids before the app rename open their new tab', () => {
		const all = addTabs({ can: () => true, role: 'super_admin' });
		expect(pickAddTab('agents', all)).toBe('companion');
		expect(pickAddTab('Receiver', all)).toBe('silent-install');
		expect(pickAddTab('silent-install', all)).toBe('silent-install');
		// Without the tab, the first one as for any other id
		expect(pickAddTab('agents', ['invites', 'manual'])).toBe('invites');
	});
});
