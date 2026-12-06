package console

import (
	"context"
	"strconv"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/chat"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/tickets"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// wazuhRaiser hands the alerts the Wazuh poller imported to the alert
// rules (wazuh.AlertRaiser), and makes the default rule with the first
// import.
type wazuhRaiser struct{ s *Server }

func (r wazuhRaiser) RaiseWazuh(ctx context.Context, list []wazuh.ImportedAlert) error {
	if r.s.deps.Alerts == nil {
		return nil
	}
	out := make([]alerts.WazuhAlert, 0, len(list))
	for _, a := range list {
		out = append(out, alerts.WazuhAlert{ConnectionID: a.ConnectionID, ConnectionName: a.ConnectionName, Manager: a.Manager,
			AlertID: a.AlertID, TimeMS: a.TimeMS, AgentID: a.AgentID, AgentName: a.AgentName, DeviceID: a.DeviceID, OrgID: a.OrgID,
			Level: a.Level, RuleID: a.RuleID, Description: a.Description, Groups: a.Groups, MITRE: a.MITRE,
			AboutNeoDesk: a.AboutNeoDesk, OwnEvent: a.OwnEvent, Link: a.Link})
	}
	return r.s.deps.Alerts.RaiseWazuh(ctx, out)
}

func (r wazuhRaiser) ImportSwitchedOn(ctx context.Context) error {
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
// one.
func (s *Server) openAlertTicket(ctx context.Context, t alerts.WazuhTicket) (int64, error) {
	door := tickets.NewAlertTickets(s.deps, chat.HubOf(s.deps).ToDevice)
	return door.Open(ctx, tickets.AlertTicket{RuleID: t.RuleID, RuleName: t.RuleName, DeviceID: t.DeviceID, Title: t.Title,
		Description: t.Description, Priority: t.Priority})
}
