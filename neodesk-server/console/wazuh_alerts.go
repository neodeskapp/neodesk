package console

import (
	"context"
	"strconv"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/chat"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/tickets"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// wazuhRaiser hands the alerts the Wazuh reader imported to the alert
// rules (wazuh.AlertRaiser), makes the default rule with the first
// import, and counts what the raised alerts still have to send.
type wazuhRaiser struct{ s *Server }

func (r wazuhRaiser) RaiseWazuh(ctx context.Context, list []wazuh.ImportedAlert) (int, map[int64]wazuh.HeldBack, error) {
	if r.s.deps.Alerts == nil {
		return 0, nil, nil
	}
	out := make([]alerts.WazuhAlert, 0, len(list))
	for _, a := range list {
		out = append(out, alerts.WazuhAlert{RowID: a.RowID, Feed: a.Feed, ConnectionID: a.ConnectionID, ConnectionName: a.ConnectionName,
			Manager: a.Manager, AlertID: a.AlertID, TimeMS: a.TimeMS, AgentID: a.AgentID, AgentName: a.AgentName, DeviceID: a.DeviceID,
			OrgID: a.OrgID, Level: a.Level, RuleID: a.RuleID, Description: a.Description, Groups: a.Groups, MITRE: a.MITRE,
			AboutNeoDesk: a.AboutNeoDesk})
	}
	n, held, err := r.s.deps.Alerts.RaiseWazuhHeld(ctx, out)
	var rows map[int64]wazuh.HeldBack
	for row, h := range held {
		if rows == nil {
			rows = map[int64]wazuh.HeldBack{}
		}
		rows[row] = wazuh.HeldBack{RuleName: h.RuleName, AfterMS: h.AfterMS}
	}
	return n, rows, err
}

// ImportSwitchedOn runs with every poll: it makes the default rule the
// first time.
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

// WorkOf counts what a connection's raised alerts still have to send.
func (r wazuhRaiser) WorkOf(ctx context.Context, connectionID string) (wazuh.AlertWork, error) {
	w, err := alerts.WazuhWorkOf(ctx, r.s.deps.Store, connectionID)
	return wazuh.AlertWork{Waiting: w.Waiting, Failed: w.Failed}, err
}

// openAlertTicket opens the ticket of a Wazuh alert rule that asks for
// one on the device, once per alert and rule.
func (s *Server) openAlertTicket(ctx context.Context, t alerts.WazuhTicket, deviceID string, after func(tx *store.Tx, ticketID int64) error) (int64, error) {
	door := tickets.NewAlertTickets(s.deps, chat.HubOf(s.deps).ToDevice)
	return door.Open(ctx, tickets.AlertTicket{AlertID: t.AlertID, RuleID: t.RuleID, RuleName: t.RuleName, DeviceID: deviceID,
		Title: t.Title, Description: t.Description, Priority: t.Priority}, after)
}

// alertTicketEvent queues ticket.created of a ticket an alert opened.
func (s *Server) alertTicketEvent(ctx context.Context, ticketID int64) error {
	return tickets.NewAlertTickets(s.deps, chat.HubOf(s.deps).ToDevice).CreatedEvent(ctx, ticketID)
}

// wazuhDeviceNow reads the device of an imported Wazuh alert as it is
// now.
func (s *Server) wazuhDeviceNow(ctx context.Context, row int64) (string, bool, error) {
	device, _, ok, err := s.deps.Wazuh.AlertDeviceNow(ctx, row)
	return device, ok, err
}

// alertRulePaused hears that the brake paused a rule: the maintenance
// gate reads its pauses again.
func (s *Server) alertRulePaused(context.Context, int64) {
	if s.deps.Maintenance != nil {
		s.deps.Maintenance.Invalidate()
	}
}

// serverAudit writes an audit entry of the server itself.
func (s *Server) serverAudit(ctx context.Context, action, details string) error {
	if s.deps.Audit == nil {
		return nil
	}
	return s.deps.Audit.Write(ctx, 0, action, details, "")
}
