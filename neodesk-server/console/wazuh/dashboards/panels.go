package dashboards

import (
	"slices"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

const (
	timestamp = "timestamp"
	ruleGroup = "rule.groups"
	ruleID    = "rule.id"
	ruleLevel = "rule.level"

	eventType = "neodesk.event.type"
	category  = "neodesk.event.category"
	action    = "neodesk.audit.action"
	actor     = "neodesk.actor.name"
	device    = "neodesk.device.id"
	link      = "neodesk.link"
)

type panel struct {
	id, title, description string
	buckets                []bucket
	filters                []condition
	columns                []string
	hours                  bool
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
	children    []condition
}

func oneOf(field string, values ...string) condition {
	return condition{kind: "terms", field: field, values: values}
}

func either(conditions ...condition) condition {
	return condition{kind: "any", children: conditions}
}

func has(field string) condition { return condition{kind: "exists", field: field} }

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
	sessions := oneOf(eventType, "session.started", "session.ended", "session.refused", "session.file_transfer", "session.alarm")
	failures := oneOf(eventType, "signin.failed", "signin.second_factor_failed")

	return []board{
		{"overview", "NeoDesk overview", "Event volume, alert levels and recent activity across NeoDesk.", []panel{
			{id: "events-over-time", title: "Events over time", description: "Alert counts by NeoDesk event category.", buckets: []bucket{overTime(), terms(category, "Category", 15)}},
			{id: "alert-levels", title: "Alerts by level", buckets: []bucket{terms(ruleLevel, "Level", 16)}},
			{id: "top-rules", title: "Top rules", description: "The ten rule IDs with the most alerts.", buckets: []bucket{terms(ruleID, "Rule ID", 10)}},
			{id: "top-devices", title: "Top devices", buckets: []bucket{terms(device, "Device ID", 10)}},
			{id: "top-actors", title: "Top actors", buckets: []bucket{terms(actor, "Actor", 10)}},
			{id: "latest-events", title: "Latest events", columns: []string{eventType, device, actor, link}},
		}},
		{"remote-sessions", "NeoDesk remote sessions", "Session starts, connection details, duration and refusals.", []panel{
			{id: "session-starts", title: "Session starts over time", buckets: []bucket{overTime()}, filters: []condition{starts}},
			{id: "session-kind", title: "Sessions by kind", buckets: []bucket{terms("neodesk.session.kind", "Kind", 10)}, filters: []condition{starts}},
			{id: "session-transport", title: "Sessions by transport", description: "Transport as recorded when the session started.", buckets: []bucket{terms("neodesk.session.transport", "Transport", 5)}, filters: []condition{starts}},
			{id: "session-attendance", title: "Attended and unattended sessions", description: "Counts by the recorded unattended value. Yes means unattended.", buckets: []bucket{terms("neodesk.session.unattended", "Unattended", 3)}, filters: []condition{starts}},
			{id: "session-operators", title: "Top session operators", buckets: []bucket{terms("neodesk.session.from_name", "Operator or source device", 10)}, filters: []condition{starts}},
			{id: "session-devices", title: "Top session devices", buckets: []bucket{terms(device, "Device ID", 10)}, filters: []condition{starts}},
			{id: "session-hours", title: "Session starts by hour (UTC)", description: "Counts across the selected time range, grouped by the UTC hour when the alert was processed.", hours: true, filters: []condition{starts}},
			{id: "session-duration", title: "Average session duration", description: "Average duration in seconds for sessions with a recorded end and duration.", buckets: []bucket{overTime(), {kind: "avg", field: "neodesk.session.duration_s", label: "Average duration (seconds)"}}, filters: []condition{oneOf(eventType, "session.ended"), has("neodesk.session.duration_s")}},
			{id: "session-refusals", title: "Session refusals", description: "Includes unattended refusals recorded in the audit log.", buckets: []bucket{overTime()}, filters: []condition{
				either(oneOf(eventType, "session.refused"), oneOf(action, "unattended_caller_refused")),
			}},
			{id: "latest-sessions", title: "Latest session events", columns: []string{eventType, device, "neodesk.session.from_name", "neodesk.session.transport", "neodesk.session.duration_s", link}, filters: []condition{sessions}},
		}},
		{"sign-ins-and-accounts", "NeoDesk sign-ins and accounts", "Sign-in outcomes, second-factor checks, and changes to accounts and roles.", []panel{
			{id: "signin-outcomes", title: "Successful and failed sign-ins", buckets: []bucket{overTime(), terms(eventType, "Sign-in result", 2)}, filters: []condition{oneOf(eventType, "signin.succeeded", "signin.failed")}},
			{id: "signin-failure-addresses", title: "Sign-in failures by address", buckets: []bucket{terms("neodesk.actor.ip", "Source address", 10)}, filters: []condition{failures}},
			{id: "signin-failure-accounts", title: "Sign-in failures by account", description: "Shows failures with a recorded acting account, including failures at the second factor.", buckets: []bucket{terms(actor, "Account name", 10)}, filters: []condition{failures, has(actor)}},
			{id: "signin-lockouts", title: "Lockouts and blocked sign-ins", buckets: []bucket{overTime(), terms(eventType, "Event", 2)}, filters: []condition{oneOf(eventType, "signin.locked_out", "signin.blocked")}},
			{id: "signin-second-factor", title: "Second-factor events", buckets: []bucket{overTime(), terms(eventType, "Event", 2)}, filters: []condition{oneOf(eventType, "signin.second_factor_required", "signin.second_factor_failed")}},
			{id: "account-role-changes", title: "Account and role changes", columns: []string{action, actor, "neodesk.target_user.name", link}, filters: []condition{auditActions("role_", "scim_user_", "org_account_", "user_create", "user_delete", "user_enabled", "user_disabled", "user_renamed", "user_role_", "user_unlocked")}},
		}},
		{"administration-and-fleet", "NeoDesk administration and fleet", "Audit records, access changes, fleet work, backups and recordings.", []panel{
			{id: "audit-volume", title: "Audit entries over time", buckets: []bucket{overTime(), terms(category, "Category", 15)}, filters: []condition{has(action)}},
			{id: "high-level-audit", title: "Audit entries at level 7 or higher", columns: []string{ruleLevel, action, actor, link}, filters: []condition{has(action), {kind: "range", field: ruleLevel, minimum: 7}}},
			{id: "access-changes", title: "Access changes", columns: []string{action, actor, "neodesk.target_user.name", link}, filters: []condition{auditActions("role_", "user_role_", "api_token_create", "api_token_delete", "api_token_revoke", "api_token_expire", "2fa_", "totp_enable", "totp_disable", "totp_recovery_codes", "access_policy_", "user_access_policy_", "user_group_access_policy_", "org_policy_", "passkey_policy_", "console_sessions_policy_")}},
			{id: "fleet-task-starts", title: "Fleet tasks started", buckets: []bucket{overTime()}, filters: []condition{
				either(oneOf(eventType, "fleet.task_started"), oneOf(action, "fleet_task_started")),
			}},
			{id: "fleet-run-status", title: "Finished fleet runs by status", buckets: []bucket{terms("neodesk.task.status", "Run status", 10)}, filters: []condition{oneOf(eventType, "fleet.run_finished")}},
			{id: "backups", title: "Backup activity", buckets: []bucket{terms(action, "Action", 12)}, filters: []condition{auditActions("backup_")}},
			{id: "recordings", title: "Recording activity", buckets: []bucket{terms(action, "Action", 15)}, filters: []condition{auditActions("recording_")}},
		}},
	}
}
