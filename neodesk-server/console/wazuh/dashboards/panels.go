package dashboards

import (
	"slices"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

const (
	timestamp       = "timestamp"
	ruleGroup       = "rule.groups"
	ruleID          = "rule.id"
	ruleLevel       = "rule.level"
	ruleDescription = "rule.description"

	eventType = "neodesk.event.type"
	reason    = "neodesk.event.reason"
	summary   = "neodesk.event.summary"
	address   = "neodesk.actor.ip"
	category  = "neodesk.event.category"
	action    = "neodesk.audit.action"
	actor     = "neodesk.actor.name"
	device    = "neodesk.device.id"
	link      = "neodesk.link"
)

type panel struct {
	id, title, description string
	buckets                []bucket
	latest                 string
	filters                []condition
	columns                []string
	hours, wide            bool
}

type board struct {
	id, title, description string
	panels                 []panel
}

type bucket struct {
	kind, field, label string
	size               int
}

func terms(field, label string, size int) bucket { return bucket{"terms", field, label, size} }
func overTime() bucket                           { return bucket{"date_histogram", timestamp, "Alert time", 0} }

type condition struct {
	kind, field string
	values      []string
	minimum     int
}

func oneOf(field string, values ...string) condition {
	return condition{kind: "terms", field: field, values: values}
}

func has(field string) condition { return condition{kind: "exists", field: field} }

func missing(field string) condition { return condition{kind: "missing", field: field} }

func auditActions(prefixes ...string) condition {
	var actions []string
	for _, row := range catalogue.Rows() {
		if row.Kind == catalogue.AuditAction && slices.ContainsFunc(prefixes, func(prefix string) bool {
			return strings.HasPrefix(row.Key, prefix)
		}) {
			actions = append(actions, row.Key)
		}
	}
	return oneOf(action, actions...)
}

func boards() []board {
	starts := oneOf(eventType, "session.started")
	sessions := oneOf(eventType, "session.started", "session.ended")
	failures := oneOf(eventType, "signin.failed", "signin.second_factor_failed")
	refused := oneOf(eventType, "session.refused")
	transfers := oneOf(eventType, "session.file_transfer")
	alarms := oneOf(eventType, "session.alarm")
	taskStarts := oneOf(eventType, "fleet.task_started")
	runEnds := oneOf(eventType, "fleet.run_finished")
	securityTypes := oneOf(eventType,
		"security.address_blocked", "security.banned_device", "security.key_mismatch", "security.rate_limited",
		"security.relay_refused", "security.new_device", "security.join_request_waiting", "security.device_token_refused",
	)
	securityReports := []condition{securityTypes, missing(summary)}

	return []board{
		{"overview", "NeoDesk overview", "Event volume, alert levels and recent activity across NeoDesk.", []panel{
			{id: "events-over-time", wide: true, title: "Events over time", description: "Alert counts by NeoDesk event category.", buckets: []bucket{overTime(), terms(category, "Category", 15)}},
			{id: "alert-levels", title: "Alerts by level", buckets: []bucket{terms(ruleLevel, "Level", 16)}},
			{id: "top-rules", title: "Top rules", description: "The ten rule IDs with the most alerts, with the description from each rule’s latest alert.", buckets: []bucket{terms(ruleID, "Rule ID", 10)}, latest: ruleDescription},
			{id: "top-devices", title: "Top devices", buckets: []bucket{terms(device, "Device ID", 10)}},
			{id: "top-actors", title: "Top actors", buckets: []bucket{terms(actor, "Actor", 10)}},
			{id: "latest-events", title: "Latest events", columns: []string{eventType, ruleDescription, device, actor, link}},
		}},
		{"remote-sessions", "NeoDesk remote sessions", "Session starts, connection details, duration, refusals, file transfers and alarms.", []panel{
			{id: "session-starts", wide: true, title: "Session starts over time", buckets: []bucket{overTime()}, filters: []condition{starts}},
			{id: "session-kind", title: "Sessions by kind", buckets: []bucket{terms("neodesk.session.kind", "Kind", 10)}, filters: []condition{starts}},
			{id: "session-transport", title: "Sessions by transport", description: "Transport as recorded when the session started.", buckets: []bucket{terms("neodesk.session.transport", "Transport", 5)}, filters: []condition{starts}},
			{id: "session-attendance", title: "Attended and unattended sessions", description: "Yes means unattended. Unknown means the device and server could not tell how the session was accepted.", buckets: []bucket{terms("neodesk.session.unattended", "Unattended", 3)}, filters: []condition{starts}},
			{id: "session-operators", title: "Top session operators", buckets: []bucket{terms("neodesk.session.from_name", "Operator or source device", 10)}, filters: []condition{starts}},
			{id: "session-devices", title: "Top session devices", buckets: []bucket{terms(device, "Device ID", 10)}, filters: []condition{starts}},
			{id: "session-refusals", title: "Unattended session refusals", description: "Unattended refusals recorded in the audit log.", buckets: []bucket{overTime()}, filters: []condition{oneOf(action, "unattended_caller_refused")}},
			{id: "session-hours", title: "Session starts by hour (UTC)", description: "Counts across the selected time range, grouped by the UTC hour when the alert was processed.", hours: true, filters: []condition{starts}},
			{id: "latest-sessions", title: "Latest session events", columns: []string{eventType, device, "neodesk.session.from_name", "neodesk.session.transport", "neodesk.session.duration_s", link}, filters: []condition{sessions}},
			{
				id: "session-refused-over-time", title: "Refused sessions over time",
				buckets: []bucket{overTime()}, filters: []condition{refused},
			},
			{
				id: "session-refused-reasons", title: "Refused sessions by reason",
				buckets: []bucket{terms(reason, "Reason", 10)}, filters: []condition{refused},
			},
			{
				id: "session-transfers-over-time", title: "File transfers over time",
				description: "Counts of transfer reports from the device.",
				buckets:     []bucket{overTime()}, filters: []condition{transfers},
			},
			{
				id: "session-transfer-directions", title: "File transfers by direction",
				buckets: []bucket{terms("neodesk.file.direction", "Direction", 2)}, filters: []condition{transfers},
			},
			{
				id: "session-alarm-kinds", title: "Session alarms by kind", wide: true,
				buckets: []bucket{terms("neodesk.session.alarm", "Alarm kind", 10)}, filters: []condition{alarms},
			},
			{
				id: "latest-session-refusals", title: "Latest refused sessions",
				columns: []string{reason, "neodesk.session.feature", device, "neodesk.session.from_id", "neodesk.session.from_ip", link},
				filters: []condition{refused},
			},
			{
				id: "latest-session-transfers", title: "Latest file transfers",
				columns: []string{"neodesk.file.direction", "neodesk.file.count", "neodesk.file.size", device, "neodesk.session.from_name", link},
				filters: []condition{transfers},
			},
			{
				id: "latest-session-alarms", title: "Latest session alarms",
				columns: []string{"neodesk.session.alarm", device, "neodesk.session.from_id", "neodesk.session.from_ip", link},
				filters: []condition{alarms},
			},
		}},
		{"sign-ins-and-accounts", "NeoDesk sign-ins and accounts", "Sign-in outcomes, second-factor checks, and changes to accounts and roles.", []panel{
			{id: "signin-outcomes", wide: true, title: "Successful and failed sign-ins", buckets: []bucket{overTime(), terms(eventType, "Sign-in result", 2)}, filters: []condition{oneOf(eventType, "signin.succeeded", "signin.failed")}},
			{id: "signin-failure-addresses", title: "Sign-in failures by address", buckets: []bucket{terms(address, "Source address", 10)}, filters: []condition{failures}},
			{id: "signin-failure-accounts", title: "Sign-in failures by account", description: "Shows failures with a recorded acting account, including failures at the second factor.", buckets: []bucket{terms(actor, "Account name", 10)}, filters: []condition{failures, has(actor)}},
			{id: "signin-lockouts", title: "Lockouts and blocked sign-ins", buckets: []bucket{overTime(), terms(eventType, "Event", 2)}, filters: []condition{oneOf(eventType, "signin.locked_out", "signin.blocked")}},
			{id: "signin-second-factor", title: "Second-factor events", buckets: []bucket{overTime(), terms(eventType, "Event", 2)}, filters: []condition{oneOf(eventType, "signin.second_factor_required", "signin.second_factor_failed")}},
			{id: "account-role-changes", title: "Account and role changes", columns: []string{action, actor, "neodesk.target_user.name", link}, filters: []condition{auditActions("role_", "scim_user_", "org_account_", "user_create", "user_delete", "user_enabled", "user_disabled", "user_renamed", "user_role_", "user_unlocked")}},
		}},
		{"administration-and-fleet", "NeoDesk administration and fleet", "Audit records, access changes, backups, recordings and fleet activity.", []panel{
			{id: "audit-volume", wide: true, title: "Audit entries over time", buckets: []bucket{overTime(), terms(category, "Category", 15)}, filters: []condition{has(action)}},
			{id: "high-level-audit", title: "Audit entries at level 7 or higher", columns: []string{ruleLevel, action, actor, link}, filters: []condition{has(action), {kind: "range", field: ruleLevel, minimum: 7}}},
			{id: "access-changes", title: "Access changes", columns: []string{action, actor, "neodesk.target_user.name", link}, filters: []condition{auditActions("role_", "user_role_", "api_token_create", "api_token_delete", "api_token_revoke", "api_token_expire", "2fa_", "totp_enable", "totp_disable", "totp_recovery_codes", "access_policy_", "user_access_policy_", "user_group_access_policy_", "org_policy_", "passkey_policy_", "console_sessions_policy_")}},
			{id: "backups", title: "Backup activity", buckets: []bucket{terms(action, "Action", 12)}, filters: []condition{auditActions("backup_")}},
			{id: "recordings", title: "Recording activity", buckets: []bucket{terms(action, "Action", 15)}, filters: []condition{auditActions("recording_")}},
			{
				id: "fleet-task-starts-by-kind", title: "Fleet tasks started by type",
				buckets: []bucket{terms("neodesk.task.kind", "Task type", 10)}, filters: []condition{taskStarts},
			},
			{
				id: "fleet-task-starts-by-actor", title: "Fleet tasks started by account",
				buckets: []bucket{terms(actor, "Started by", 10)}, filters: []condition{taskStarts, has(actor)},
			},
			{
				id: "fleet-run-status", title: "Finished fleet runs by status over time", wide: true,
				buckets: []bucket{overTime(), terms("neodesk.task.status", "Run status", 10)}, filters: []condition{runEnds},
			},
			{
				id: "latest-failed-fleet-runs", title: "Latest failed fleet runs",
				description: "Includes runs recorded as failed, timed out, unsupported or cancelled.",
				columns:     []string{"neodesk.task.name", "neodesk.task.run_id", device, "neodesk.task.status", "neodesk.task.exit_code", link},
				filters:     []condition{runEnds, oneOf("neodesk.event.outcome", "failure")},
			},
		}},
		{"security-events", "NeoDesk security events", "Registration and connection refusals, device trust events, and summaries from event limits.", []panel{
			{
				id: "security-events-over-time", title: "Security reports over time by type", wide: true,
				description: "Counts individual alert records apart from suppression summaries. A report can describe several occurrences.",
				buckets:     []bucket{overTime(), terms(eventType, "Event type", 8)}, filters: securityReports,
			},
			{
				id: "security-event-reasons", title: "Security reports by reason",
				buckets: []bucket{terms(reason, "Reason", 12)}, filters: securityReports,
			},
			{
				id: "security-top-addresses", title: "Top addresses in security reports",
				buckets: []bucket{terms(address, "Source address", 10)}, filters: []condition{securityTypes, missing(summary), has(address)},
			},
			{
				id: "security-relay-node-reports", title: "Relay node refusal reports",
				columns: []string{"neodesk.security.node_id", reason, "neodesk.security.count", link},
				filters: []condition{oneOf(eventType, "security.relay_refused"), missing(summary), has("neodesk.security.node_id")},
			},
			{
				id: "security-device-token-refusals", title: "Device token refusal reports",
				columns: []string{address, reason, "neodesk.security.count", link},
				filters: []condition{oneOf(eventType, "security.device_token_refused"), missing(summary)},
			},
			{
				id: "security-waiting-join-requests", title: "Waiting join requests",
				columns: []string{"neodesk.event.subject", "neodesk.security.claimed_id", "neodesk.security.waiting_s", link},
				filters: []condition{oneOf(eventType, "security.join_request_waiting"), missing(summary)},
			},
			{
				id: "security-suppression-summaries", title: "Security event suppression summaries",
				description: "Each row summarizes reports omitted by a cap. The suppressed value gives the number omitted.",
				columns:     []string{eventType, address, reason, "neodesk.event.suppressed", link},
				filters:     []condition{securityTypes, oneOf(summary, "yes")},
			},
		}},
	}
}
