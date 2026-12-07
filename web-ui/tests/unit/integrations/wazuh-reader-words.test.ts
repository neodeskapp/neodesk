/**
 * What the first run on a real server showed in English in a German
 * console: the rule the server makes with the first import, the alert it
 * raised from a Wazuh alert, the ticket's "created by", and the delivery
 * log's skip. Each is said in the reader's language from the same texts
 * and values the Go code writes, so a change there fails here.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { readingText } from '#lib/automation/reading.ts';
import { t, setStrings } from '#lib/i18n/i18n.svelte.ts';
import { hasScore } from '#lib/integrations/wazuh/device-state.ts';
import {
	DEFAULT_COOLDOWN_SECONDS,
	DEFAULT_WAZUH_RULE,
	MAX_STORED_ALERTS,
	ruleDescriptionText,
	ruleNameText
} from '#lib/integrations/wazuh/alerts.ts';
import { FROM_WAZUH_SKIP } from '#lib/integrations/wazuh/results.ts';
import { openedByAlert } from '#lib/support/tickets.ts';
import type { AlertRule } from '#lib/api/automation.ts';
import { ruleBody, ruleValues } from '#lib/rules/automation.ts';

const server = resolve(__dirname, '../../../../neodesk-server');
const goSource = (file: string) => readFileSync(resolve(server, file), 'utf8');
const lang = (code: string) =>
	JSON.parse(readFileSync(resolve(server, `console/static/files/lang/${code}.json`), 'utf8'));

afterAll(() => setStrings('en', 'ltr', {}));

describe('Wazuh texts in the reader language', () => {
	it('knows the default rule, the cooldown, the cap and the skip as the server writes them', () => {
		const alerts = goSource('console/alerts/wazuh.go');
		expect(alerts).toContain(`DefaultWazuhRuleName        = "${DEFAULT_WAZUH_RULE.name}"`);
		expect(alerts).toContain(`DefaultWazuhRuleDescription = "${DEFAULT_WAZUH_RULE.description}"`);
		expect(goSource('console/alerts/engine.go')).toContain(
			`const DefaultCooldownSecs = ${DEFAULT_COOLDOWN_SECONDS}`
		);
		expect(goSource('console/wazuh/alerts_store.go')).toMatch(
			new RegExp(`MaxAlertRows = ${MAX_STORED_ALERTS.toLocaleString('en').replaceAll(',', '_')}`)
		);
		expect(goSource('console/wazuh/event_sink.go')).toContain(`Err: "${FROM_WAZUH_SKIP}"`);
		expect(goSource('console/routes/tickets/alerts.go')).toContain(
			'func alertCreator(alertID int64) string { return "alert #" + strconv.FormatInt(alertID, 10) }'
		);
	});

	it('says the default rule in German and keeps a name an admin wrote', () => {
		setStrings('de', 'ltr', lang('de'));
		expect(ruleNameText(DEFAULT_WAZUH_RULE.name)).toBe('Wazuh-Alarm ab Stufe 12');
		expect(ruleDescriptionText(DEFAULT_WAZUH_RULE.description)).toBe(
			'Angelegt, als die erste Wazuh-Verbindung begann, Alarme zu lesen.'
		);
		expect(ruleNameText('Fernhill proof')).toBe('Fernhill proof');
		expect(ruleDescriptionText('')).toBe('');
	});

	it("keeps the server's own words when its rule is saved in German, and what an admin typed", () => {
		setStrings('de', 'ltr', lang('de'));
		const stored = {
			...DEFAULT_WAZUH_RULE,
			id: 41,
			enabled: true,
			condition_type: 'wazuh_alert',
			condition_op: 'gte',
			condition_value: 12,
			severity: 'critical',
			scope_device_id: null,
			cooldown_seconds: 900,
			notify_emails: '',
			condition_field: null,
			created_by: 'system',
			created_at: '2026-12-07T15:52:00Z',
			wazuh: {
				min_level: 12,
				groups: [],
				rule_ids: [],
				mitre_ids: [],
				devices: '',
				connection_id: '',
				unlinked: true,
				neodesk_events: false,
				open_ticket: false,
				brake_per_hour_count: 60
			}
		} as unknown as AlertRule;
		const values = ruleValues(stored);
		expect(values.name).toBe('Wazuh-Alarm ab Stufe 12');
		const saved = ruleBody({ ...values, wazuh: { ...values.wazuh, min_level: 10 } }, stored);
		expect(saved.ok && saved.body).toMatchObject({ ...DEFAULT_WAZUH_RULE, condition_value: 10 });
		const renamed = ruleBody({ ...values, name: 'Wazuh ab 12' }, stored);
		expect(renamed.ok && renamed.body).toMatchObject({
			name: 'Wazuh ab 12',
			description: DEFAULT_WAZUH_RULE.description
		});
		// A new rule an admin names like the translation keeps its name
		const fresh = ruleBody({ ...values, name: 'Wazuh-Alarm ab Stufe 12' });
		expect(fresh.ok && fresh.body).toMatchObject({ name: 'Wazuh-Alarm ab Stufe 12' });
	});

	it('writes an alert raised from Wazuh, and its ticket creator, in German', () => {
		setStrings('de', 'ltr', lang('de'));
		const stored = {
			kind: 'wazuh',
			wazuh_rule: '5710',
			level: 5,
			device: 'ndlab-linux (523280558)',
			description: 'sshd: Attempt to login using a non-existent user'
		};
		expect(readingText(stored, t)).toBe(
			'Wazuh-Regel 5710, Stufe 5, auf ndlab-linux (523280558): sshd: Attempt to login using a non-existent user'
		);
		expect(readingText({ ...stored, device: '' }, t)).toBe(
			'Wazuh-Regel 5710, Stufe 5: sshd: Attempt to login using a non-existent user'
		);
		expect(readingText({ ...stored, level: undefined }, t)).toBe('');
		expect(openedByAlert({ created_by: 'alert #6' })).toBe('6');
		expect(openedByAlert({ created_by: 'e2e_admin' })).toBeNull();
		expect(t('tickets.created_by_alert', { id: '6' })).toBe('NeoDesk-Alarm #6');
	});

	it('uses one word for agent in every Wazuh string of a language', () => {
		// The words other strings of these files used for a Wazuh agent
		const other: Record<string, RegExp> = {
			ko: /대리인|요원/,
			th: /ตัวแทน/,
			vi: /đại lý|Tập đoàn/i,
			zh: /特工/
		};
		for (const [code, wrong] of Object.entries(other)) {
			const strings = lang(code) as Record<string, Record<string, unknown>>;
			const mixed = ['wazuh', 'wazuh_agents', 'wazuh_state', 'wazuh_alerts'].flatMap((section) =>
				Object.entries(strings[section] ?? {})
					.filter(([, text]) => typeof text === 'string' && wrong.test(text))
					.map(([key]) => `${section}.${key}`)
			);
			expect(mixed, code).toEqual([]);
		}
	});

	it('shows no score for a finding of unknown severity', () => {
		expect(hasScore({ severity: '', score: 0 })).toBe(false);
		expect(hasScore({ severity: 'unknown', score: 0 })).toBe(false);
		expect(hasScore({ severity: 'low', score: 0 })).toBe(true);
		expect(hasScore({ severity: '', score: 5.3 })).toBe(true);
	});
});
