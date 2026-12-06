package alerts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/jsbind"
	"github.com/neodeskapp/neodesk/neodesk-server/console/mail"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A rule of the type wazuh_alert raises a NeoDesk alert for the alerts
// NeoDesk imports from Wazuh (package console/wazuh, B4). What it
// matches is in alert_rule_wazuh: the lowest Wazuh level, Wazuh rule
// groups (any of them), Wazuh rule ids, MITRE technique ids (a technique
// matches its sub-techniques too), the devices as a scope like a
// maintenance window's (empty for all), optionally one connection, and
// two switches:
//
//   - unlinked: alerts of agents linked to no device match too. Such an
//     alert has no device: no maintenance window holds it and no mute of
//     a device drops it (a pause of the rule does), and its cooldown runs
//     per rule and Wazuh agent instead of per rule and device. A rule
//     whose devices name a scope never matches such an alert.
//   - neodesk_events: alerts about events NeoDesk sent to Wazuh match
//     too. Without it they never do (the loop guard).
//
// A match goes through the Gate like every other alert (pause, mute,
// maintenance, quiet hours) and the rule's cooldown per device, is
// written to alert_history with source "wazuh", the Wazuh alert's
// external id (unique per rule: an alert is raised once by a rule however
// often a poll hands it over) and the organization, and when it is sent:
// alert.raised with Source wazuh (the Wazuh event target never sends it
// back, and the channels of the rule get it), the rule's mail, and, when
// the rule asks, a ticket on the device.

// RuleTypeWazuh is the condition type of the rules on Wazuh alerts.
const RuleTypeWazuh = "wazuh_alert"

// SourceWazuh is alert_history.source of an alert raised from Wazuh.
const SourceWazuh = "wazuh"

// WazuhRule is a row of alert_rule_wazuh.
type WazuhRule struct {
	MinLevel      int      `json:"min_level"`
	Groups        []string `json:"groups"`
	RuleIDs       []string `json:"rule_ids"`
	MITRE         []string `json:"mitre_ids"`
	Devices       string   `json:"devices"`
	ConnectionID  string   `json:"connection_id"`
	Unlinked      bool     `json:"unlinked"`
	NeoDeskEvents bool     `json:"neodesk_events"`
	OpenTicket    bool     `json:"open_ticket"`
}

// What a rule's lists hold, at most.
var (
	wazuhGroupPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	wazuhRuleIDPattern = regexp.MustCompile(`^[0-9]{1,9}$`)
	wazuhMITREPattern  = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	wazuhConnPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
)

const (
	maxWazuhList    = 50
	maxWazuhDevices = 4000
)

// CheckWazuhRule says what is wrong with a rule's Wazuh part, "" when
// nothing is. The message names the field.
func CheckWazuhRule(r WazuhRule) string {
	if r.MinLevel < 0 || r.MinLevel > 16 {
		return "Invalid wazuh.min_level: a Wazuh level from 0 to 16"
	}
	for _, l := range []struct {
		name    string
		list    []string
		pattern *regexp.Regexp
	}{{"groups", r.Groups, wazuhGroupPattern}, {"rule_ids", r.RuleIDs, wazuhRuleIDPattern}, {"mitre_ids", r.MITRE, wazuhMITREPattern}} {
		if len(l.list) > maxWazuhList {
			return "Invalid wazuh." + l.name + ": at most 50"
		}
		for _, v := range l.list {
			if !l.pattern.MatchString(v) {
				return "Invalid wazuh." + l.name + ": " + strconv.Quote(v)
			}
		}
	}
	if len(r.Devices) > maxWazuhDevices || strings.ContainsRune(r.Devices, 0) {
		return "Invalid wazuh.devices"
	}
	if r.ConnectionID != "" && !wazuhConnPattern.MatchString(r.ConnectionID) {
		return "Invalid wazuh.connection_id"
	}
	return ""
}

func joinNames(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return "," + strings.Join(list, ",") + ","
}

func splitNames(s string) []string {
	out := []string{}
	for _, v := range strings.Split(strings.Trim(s, ","), ",") {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// SetWazuhRule writes the Wazuh part of a rule.
func SetWazuhRule(ctx context.Context, q store.Querier, ruleID int64, r WazuhRule) error {
	_, err := q.Exec(ctx, `INSERT INTO alert_rule_wazuh (rule_id, min_level, rule_groups, rule_ids, mitre, devices, connection_id, unlinked,
		neodesk_events, open_ticket) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (rule_id) DO UPDATE SET min_level = excluded.min_level, rule_groups = excluded.rule_groups, rule_ids = excluded.rule_ids,
		mitre = excluded.mitre, devices = excluded.devices, connection_id = excluded.connection_id, unlinked = excluded.unlinked,
		neodesk_events = excluded.neodesk_events, open_ticket = excluded.open_ticket`,
		ruleID, r.MinLevel, joinNames(r.Groups), joinNames(r.RuleIDs), joinNames(r.MITRE), r.Devices, r.ConnectionID,
		b2i(r.Unlinked), b2i(r.NeoDeskEvents), b2i(r.OpenTicket))
	if err != nil {
		return fmt.Errorf("set the Wazuh part of alert rule %d: %w", ruleID, err)
	}
	return nil
}

// ClearWazuhRule removes the Wazuh part of a rule.
func ClearWazuhRule(ctx context.Context, q store.Querier, ruleID int64) error {
	if _, err := q.Exec(ctx, `DELETE FROM alert_rule_wazuh WHERE rule_id = ?`, ruleID); err != nil {
		return fmt.Errorf("clear the Wazuh part of alert rule %d: %w", ruleID, err)
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// WazuhRules reads the Wazuh part of every rule, by rule id as text.
func WazuhRules(ctx context.Context, q store.Querier) (map[string]*WazuhRule, error) {
	rows, err := q.Query(ctx, `SELECT rule_id, min_level, rule_groups, rule_ids, mitre, devices, connection_id, unlinked, neodesk_events,
		open_ticket FROM alert_rule_wazuh`)
	if err != nil {
		return nil, fmt.Errorf("read the Wazuh alert rules: %w", err)
	}
	defer rows.Close()
	out := map[string]*WazuhRule{}
	for rows.Next() {
		var id int64
		var r WazuhRule
		var groups, ids, mitre string
		var unlinked, neodesk, ticket int
		if err := rows.Scan(&id, &r.MinLevel, &groups, &ids, &mitre, &r.Devices, &r.ConnectionID, &unlinked, &neodesk, &ticket); err != nil {
			return nil, fmt.Errorf("read the Wazuh alert rules: %w", err)
		}
		r.Groups, r.RuleIDs, r.MITRE = splitNames(groups), splitNames(ids), splitNames(mitre)
		r.Unlinked, r.NeoDeskEvents, r.OpenTicket = unlinked != 0, neodesk != 0, ticket != 0
		out[strconv.FormatInt(id, 10)] = &r
	}
	return out, rows.Err()
}

// WazuhAlert is an alert imported from Wazuh as the rules see it: the
// first alert of a row of wazuh_alerts.
type WazuhAlert struct {
	ConnectionID   string
	ConnectionName string
	Manager        string
	AlertID        string
	TimeMS         int64
	AgentID        string
	AgentName      string
	// DeviceID is the device the agent was linked to when the alert was
	// read; "" for an agent linked to none.
	DeviceID     string
	OrgID        string
	Level        int
	RuleID       string
	Description  string
	Groups       []string
	MITRE        []string
	AboutNeoDesk bool
	OwnEvent     bool
	// Link opens the alert in the Wazuh dashboard; "" without one.
	Link string
}

// ExternalID names the alert in alert_history: the connection, the
// agent, the manager and Wazuh's alert id. The agent comes second, so the
// cooldown of an unlinked agent finds its alerts by the prefix.
func (a WazuhAlert) ExternalID() string { return a.agentKey() + a.Manager + "|" + a.AlertID }

func (a WazuhAlert) agentKey() string { return "wazuh|" + a.ConnectionID + "|" + a.AgentID + "|" }

// WazuhTicket is the ticket a rule opens for an alert it sent.
type WazuhTicket struct {
	RuleID, RuleName  string
	DeviceID          string
	Title             string
	Description       string
	Priority          string
}

// Matches reports whether the rule's Wazuh part takes the alert, before
// its devices are looked at.
func (r *WazuhRule) Matches(a WazuhAlert) bool {
	if r.ConnectionID != "" && r.ConnectionID != a.ConnectionID {
		return false
	}
	if a.Level < r.MinLevel {
		return false
	}
	if a.AboutNeoDesk && !r.NeoDeskEvents {
		return false
	}
	if a.DeviceID == "" && !r.Unlinked {
		return false
	}
	if len(r.RuleIDs) > 0 && !contains(r.RuleIDs, a.RuleID) {
		return false
	}
	if len(r.Groups) > 0 {
		hit := false
		for _, g := range a.Groups {
			hit = hit || contains(r.Groups, g)
		}
		if !hit {
			return false
		}
	}
	if len(r.MITRE) > 0 {
		hit := false
		for _, m := range a.MITRE {
			for _, want := range r.MITRE {
				hit = hit || m == want || strings.HasPrefix(m, want+".")
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// allDevices is the scope of every device.
func allDevices(scope string) bool {
	s := strings.TrimSpace(scope)
	return s == "" || strings.EqualFold(s, "all")
}

// RaiseWazuh decides on imported alerts: every enabled rule of the type
// wazuh_alert that matches one raises an alert for it, through the Gate
// and the cooldown. An error leaves the rest to the caller's next try;
// an alert a rule raised already is refused by its external id.
func (e *Engine) RaiseWazuh(ctx context.Context, list []WazuhAlert) error {
	rules := e.loadRules(ctx, RuleTypeWazuh)
	if len(rules) == 0 || len(list) == 0 {
		return nil
	}
	parts, err := WazuhRules(ctx, e.opts.DB)
	if err != nil {
		return err
	}
	scopes := map[string]map[string]bool{}
	for _, a := range list {
		for _, rule := range rules {
			if err := ctx.Err(); err != nil {
				return err
			}
			wr := parts[rule.ID.ToString()]
			if wr == nil || !wr.Matches(a) {
				continue
			}
			if rule.ScopeDeviceID.Truthy() && rule.ScopeDeviceID.ToString() != a.DeviceID {
				continue
			}
			if !allDevices(wr.Devices) {
				if a.DeviceID == "" {
					continue
				}
				in, ok := scopes[wr.Devices]
				if !ok {
					in, err = e.resolveScope(ctx, wr.Devices)
					if err != nil {
						return err
					}
					scopes[wr.Devices] = in
				}
				if !in[a.DeviceID] {
					continue
				}
			}
			if _, err := e.raiseWazuh(ctx, rule, wr, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveScope names the devices of a rule's scope.
func (e *Engine) resolveScope(ctx context.Context, scope string) (map[string]bool, error) {
	if e.opts.Resolve == nil {
		return nil, errors.New("the devices of a Wazuh alert rule can't be resolved here")
	}
	ids, err := e.opts.Resolve(ctx, scope)
	if err != nil {
		// A scope that names nothing known any more matches nothing; the
		// rule stays quiet instead of holding up every other rule
		e.log.Error("Devices of a Wazuh alert rule not resolved: " + err.Error())
		return map[string]bool{}, nil
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// WazuhMessage is the stored text of an alert raised from Wazuh.
func WazuhMessage(rule string, a WazuhAlert) string {
	agent := a.AgentName
	if agent == "" {
		agent = "agent " + a.AgentID
	}
	return rule + ": Wazuh rule " + a.RuleID + ", level " + strconv.Itoa(a.Level) + ", on " + agent + ": " + a.Description
}

// raiseWazuh raises one alert of a rule. ok is false when it raised
// none: the Gate dropped it, the cooldown held it, or the rule raised it
// before.
func (e *Engine) raiseWazuh(ctx context.Context, rule Rule, wr *WazuhRule, a WazuhAlert) (ok bool, err error) {
	var t texts
	name := t.of(rule.Name)
	if t.err != nil {
		return false, t.err
	}
	cooldown, err := ruleCooldown(rule.CooldownSecs)
	if err != nil {
		return false, err
	}
	severity := rule.Severity.Or(jsbind.String("warning"))
	sev, _ := jsString(severity)
	ruleID := int64(rule.ID.ToNumber())
	var decision Decision
	if e.opts.Gate != nil {
		decision = e.opts.Gate.Decide(ctx, Due{RuleID: rule.ID.ToString(), DeviceID: a.DeviceID, Severity: sev, At: e.now()})
	}
	if decision.Drop {
		return false, nil
	}
	message := WazuhMessage(name, a)
	db := e.opts.DB
	var triggeredAt string
	err = db.InTx(ctx, func(tx *store.Tx) error {
		lockOn := a.DeviceID
		if lockOn == "" {
			lockOn = a.agentKey()
		}
		if tx.Dialect() == store.Postgres {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(?)", cooldownLockKey(rule.ID, jsbind.String(lockOn))); err != nil {
				return fmt.Errorf("lock the alert cooldown: %w", err)
			}
		}
		recent, err := e.recentWazuh(ctx, tx, rule, a, cooldown, decision.Hold != nil)
		if err != nil || recent {
			return err
		}
		if err := tx.QueryRow(ctx, tx.Pick(`SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`,
			`SELECT to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`)).Scan(&triggeredAt); err != nil {
			return fmt.Errorf("read the database's time: %w", err)
		}
		var device, org any
		if a.DeviceID != "" {
			device = a.DeviceID
		}
		if a.OrgID != "" {
			org = a.OrgID
		}
		var id int64
		err = tx.QueryRow(ctx, `INSERT INTO alert_history (rule_id, device_id, severity, message, triggered_at, source, external_id, org_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (rule_id, external_id) WHERE external_id IS NOT NULL DO NOTHING RETURNING id`,
			ruleID, device, sev, message, triggeredAt, SourceWazuh, a.ExternalID(), org).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("write the alert: %w", err)
		}
		ok = true
		if decision.Hold == nil && !decision.Quiet {
			return nil
		}
		kind, windowID, windowName := "quiet", "", ""
		if decision.Hold != nil {
			kind, windowID, windowName = "window", decision.Hold.WindowID, decision.Hold.WindowName
		}
		_, err = tx.Exec(ctx, `INSERT INTO maintenance_alert_marks (alert_id, kind, rule_id, device_id, window_id, window_name, created_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, id, kind, ruleID, a.DeviceID, windowID, windowName, time.Now().UnixMilli())
		return err
	})
	if err != nil || !ok {
		return false, err
	}
	switch {
	case decision.Hold != nil:
		e.log.Info("ALERT held by maintenance window " + decision.Hold.WindowName + ": " + message + " for " + a.DeviceID)
		return true, nil
	case decision.Quiet:
		e.log.Info("ALERT recorded in quiet hours: " + message)
		return true, nil
	}
	e.log.Info("ALERT fired: " + message)
	if e.opts.Integrations != nil {
		ev := integrations.Event{
			Type: integrations.AlertRaised, Subject: name, Source: integrations.SourceWazuh, OrganizationID: a.OrgID,
			Link: integrations.AlertsLink(),
			Data: map[string]any{
				"rule_id": rule.ID.ToString(), "rule_name": name, "severity": sev, "message": message, "metric": RuleTypeWazuh,
				"triggered_at": triggeredAt, "source": SourceWazuh,
				"wazuh": map[string]any{
					"connection_id": a.ConnectionID, "connection_name": a.ConnectionName, "manager": a.Manager, "alert_id": a.AlertID,
					"agent_id": a.AgentID, "agent_name": a.AgentName, "level": a.Level, "rule_id": a.RuleID,
					"description": a.Description, "groups": a.Groups, "mitre_ids": a.MITRE, "about_neodesk": a.AboutNeoDesk,
					"time": time.UnixMilli(a.TimeMS).UTC().Format(time.RFC3339Nano), "link": a.Link,
				},
			},
		}
		if a.DeviceID != "" {
			ev.Device, ev.Link = &integrations.Device{ID: a.DeviceID}, integrations.DeviceLink(a.DeviceID)
		}
		e.opts.Integrations.Emit(ctx, ev)
	}
	if rule.NotifyEmails.Truthy() && e.opts.Mail != nil {
		device := jsbind.Null
		if a.DeviceID != "" {
			device = jsbind.String(a.DeviceID)
		}
		e.mailAlert(
			mail.Alert{Severity: severity, DeviceID: device, Message: jsbind.String(message), TriggeredAt: jsbind.String(triggeredAt)},
			mail.AlertRule{
				Name: rule.Name, Description: rule.Description, ConditionType: rule.ConditionType,
				ConditionOp: rule.ConditionOp, ConditionValue: rule.ConditionValue, NotifyEmails: rule.NotifyEmails,
			})
	}
	if wr.OpenTicket && e.opts.Ticket != nil {
		priority := map[string]string{"critical": "high", "warning": "medium", "info": "low"}[sev]
		if priority == "" {
			priority = "medium"
		}
		agent := a.AgentName
		if agent == "" {
			agent = a.AgentID
		}
		desc := "Wazuh raised rule " + a.RuleID + " (level " + strconv.Itoa(a.Level) + ") on agent " + agent + " at " +
			time.UnixMilli(a.TimeMS).UTC().Format(time.RFC3339) + ":\n" + a.Description + "\n\nNeoDesk alert rule: " + name + "."
		if a.Link != "" {
			desc += "\nIn Wazuh: " + a.Link
		}
		if _, err := e.opts.Ticket(ctx, WazuhTicket{RuleID: rule.ID.ToString(), RuleName: name, DeviceID: a.DeviceID,
			Title: "Wazuh: " + clipText(a.Description, 120), Description: desc, Priority: priority}); err != nil {
			e.log.Error("Ticket for a Wazuh alert not opened: " + err.Error())
		}
	}
	return true, nil
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// recentWazuh is the cooldown: an alert of the rule for the device (or,
// without one, for the agent) within cooldown seconds, by the database's
// clock. Alerts a window held count only for alerts a window holds.
func (e *Engine) recentWazuh(ctx context.Context, tx *store.Tx, rule Rule, a WazuhAlert, cooldown float64, held bool) (bool, error) {
	if a.DeviceID != "" {
		recent, err := GetRecentAlert(ctx, tx, rule.ID, jsbind.String(a.DeviceID), jsbind.Number(cooldown))
		if err != nil || recent || !held {
			return recent, err
		}
		return GetRecentHeldAlert(ctx, tx, rule.ID, jsbind.String(a.DeviceID), jsbind.Number(cooldown))
	}
	prefix := a.agentKey()
	var id int64
	err := tx.QueryRow(ctx, tx.Pick(
		`SELECT id FROM alert_history WHERE rule_id = ? AND device_id IS NULL AND source = 'wazuh' AND substr(external_id, 1, ?) = ?
		   AND datetime(triggered_at) > datetime('now', '-' || ? || ' seconds') LIMIT 1`,
		`SELECT id FROM alert_history WHERE rule_id = ? AND device_id IS NULL AND source = 'wazuh' AND substr(external_id, 1, ?) = ?
		   AND triggered_at > NOW() - INTERVAL '1 second' * ? LIMIT 1`),
		int64(rule.ID.ToNumber()), len(prefix), prefix, int64(cooldown)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look for a recent alert: %w", err)
	}
	return true, nil
}

// DefaultWazuhRuleName is the rule made with the first import.
const DefaultWazuhRuleName = "Wazuh alert of level 12 or higher"

// defaultWazuhRuleKey in settings records that the rule was made once: an
// admin who deletes it doesn't get it back.
const defaultWazuhRuleKey = "wazuh_default_alert_rule"

// EnsureDefaultWazuhRule makes the rule "Wazuh alert of level 12 or
// higher" the first time an import starts, on any connection: critical,
// for every device and for agents linked to none, without alerts about
// NeoDesk's own events. It answers the new rule's id, 0 when it was made
// before.
func EnsureDefaultWazuhRule(ctx context.Context, db *store.DB) (int64, error) {
	var id int64
	err := db.InTx(ctx, func(tx *store.Tx) error {
		res, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES (?, 'made') ON CONFLICT (key) DO NOTHING`, defaultWazuhRuleKey)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		if err := tx.QueryRow(ctx, `INSERT INTO alert_rules (name, description, enabled, condition_type, condition_op, condition_value,
			severity, scope_device_id, cooldown_secs, notify_emails, created_by)
			VALUES (?, ?, `+tx.Pick("1", "TRUE")+`, ?, 'gte', 12, 'critical', NULL, ?, '', 'system') RETURNING id`,
			DefaultWazuhRuleName, "Made when the first Wazuh connection started reading alerts.", RuleTypeWazuh, DefaultCooldownSecs).Scan(&id); err != nil {
			return err
		}
		if err := SetWazuhRule(ctx, tx, id, WazuhRule{MinLevel: 12, Unlinked: true}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE settings SET value = ? WHERE key = ?`, strconv.FormatInt(id, 10), defaultWazuhRuleKey)
		return err
	})
	return id, err
}
