import { describe, expect, test } from 'vitest';
import { canHold, holdByDefault, holdChosen } from '../../../src/lib/maintenance/fleet-hold.ts';

describe('hold alerts while a fleet task runs', () => {
	test('update and restart tasks hold by default, install and script do not', () => {
		expect(holdByDefault('update')).toBe(true);
		expect(holdByDefault('restart')).toBe(true);
		expect(holdByDefault('install')).toBe(false);
		expect(holdByDefault('script')).toBe(false);
	});
	test('only the four types, and no repeating task, offer it', () => {
		expect(canHold('script', 'immediate')).toBe(true);
		expect(canHold('install', 'once')).toBe(true);
		expect(canHold('file_deploy', 'immediate')).toBe(false);
		expect(canHold('update', 'cron')).toBe(false);
	});
	test("what the person chose wins over the type's default", () => {
		expect(holdChosen('update', 'immediate', null)).toBe(true);
		expect(holdChosen('update', 'immediate', false)).toBe(false);
		expect(holdChosen('script', 'immediate', true)).toBe(true);
		expect(holdChosen('registry', 'immediate', true)).toBe(false);
	});
});
