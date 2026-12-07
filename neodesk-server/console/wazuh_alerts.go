package console

import (
	"context"
	"strconv"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/maintenance"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/chat"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/tickets"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// wazuhRaiser hands the alerts the Wazuh reader imported to the alert
// rules (wazuh.AlertRaiser), and makes the default rule with the first
// import.
type wazuhRaiser struct{ s *Server }

func (r wazuhRaiser) RaiseWazuh(ctx context.Context, list []wazuh.ImportedAlert) (int, error) {
	if r.s.deps.Alerts == nil {
		return 0, nil
	}
	out := make([]alerts.WazuhAlert, 0, len(list))
	for _, a := range list {
		out = append(out, alerts.WazuhAlert{ConnectionID: a.ConnectionID, ConnectionName: a.ConnectionName, Manager: a.Manager,
			AlertID: a.AlertID, TimeMS: a.TimeMS, AgentID: a.AgentID, AgentName: a.AgentName, DeviceID: a.DeviceID, OrgID: a.OrgID,
			Level: a.Level, RuleID: a.RuleID, Description: a.Description, Groups: a.Groups, MITRE: a.MITRE, AboutNeoDesk: a.AboutNeoDesk})
	}
	return r.s.deps.Alerts.RaiseWazuh(ctx, out)
}

// ImportSwitchedOn runs with every poll: it makes the default rule the
// first time, and finishes what raised alerts still have to send. A step
// of that work that fails (the ticket door, the queue) is logged and
// tried again with the next poll; it never holds up the default rule.
func (r wazuhRaiser) ImportSwitchedOn(ctx context.Context) error {
	if r.s.deps.Alerts != nil {
		if err := r.s.deps.Alerts.RunWazuhWorkOnce(ctx); err != nil && r.s.deps.Log != nil {
			r.s.deps.Log.Child("Alerts").Error("What alerts raised from Wazuh still have to send failed:", err)
		}
	}
	id, err := alerts.EnsureDefaultWazuhRule(ctx, r.s.deps.Store)
	if err != nil || id == 0 {
		return err
	}
	if r.s.deps.Audit != nil {
		_ = r.s.deps.Audit.Write(ctx, 0, "alert_rule_created", "Rule: "+alerts.DefaultWazuhRuleName+
			" (#"+strconv.FormatInt(id, 10)+", made when the first Wazuh connection started reading alerts)", "")
	}
	return nil
}

// openAlertTicket opens the ticket of a Wazuh alert rule that asks for
// one, once per alert.
func (s *Server) openAlertTicket(ctx context.Context, t alerts.WazuhTicket) (int64, error) {
	door := tickets.NewAlertTickets(s.deps, chat.HubOf(s.deps).ToDevice)
	return door.Open(ctx, tickets.AlertTicket{AlertID: t.AlertID, RuleID: t.RuleID, RuleName: t.RuleName, DeviceID: t.DeviceID,
		Title: t.Title, Description: t.Description, Priority: t.Priority})
}

// pauseAlertRule pauses a rule until a person resumes it (the brake of a
// Wazuh alert rule): the longest pause there is, 366 days.
func (s *Server) pauseAlertRule(ctx context.Context, ruleID int64) error {
	now := time.Now()
	sz := &maintenance.Snooze{RuleID: ruleID, UntilMS: httpx.MilliTime(now.AddDate(0, 0, 366).UnixMilli()), CreatedBy: "system",
		CreatedMS: httpx.MilliTime(now.UnixMilli())}
	if err := maintenance.SetSnooze(ctx, s.deps.Store, sz); err != nil {
		return err
	}
	if s.deps.Maintenance != nil {
		s.deps.Maintenance.Invalidate()
	}
	return nil
}

// serverAudit writes an audit entry of the server itself.
func (s *Server) serverAudit(ctx context.Context, action, details string) {
	if s.deps.Audit != nil {
		_ = s.deps.Audit.Write(ctx, 0, action, details, "")
	}
}
