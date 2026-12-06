package tickets

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/jsbind"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// AlertTickets is the alert rules' door into the tickets: a rule that
// asks for it opens a ticket on the device of an alert it sent (a Wazuh
// alert rule, package alerts). The ticket is the staff's, created by
// "alert #<alert>", and the server writes its audit entry, since no
// account opened it.
type AlertTickets struct{ h *handlers }

// NewAlertTickets returns the door. push reaches the computers' chat
// sockets, as for Register.
func NewAlertTickets(d *kit.Deps, push Push) *AlertTickets {
	h := newHandlers(d)
	h.push = push
	return &AlertTickets{h: h}
}

// AlertTicket is the ticket of an alert: the alert (its row in
// alert_history), the rule, the device, the title, the text and the
// priority (low, medium, high, critical; medium for anything else).
type AlertTicket struct {
	AlertID                                                  int64
	RuleID, RuleName, DeviceID, Title, Description, Priority string
}

// alertCreator is created_by of the ticket an alert opened: the alert's
// row, which makes the ticket once.
func alertCreator(alertID int64) string { return "alert #" + strconv.FormatInt(alertID, 10) }

// Open makes the ticket and answers its number; a ticket the alert opened
// before is answered again, so a retry opens none twice. ctx carries the
// alert's source (auditlog.WithSource): the ticket's event and audit
// entry carry it too.
func (a *AlertTickets) Open(ctx context.Context, t AlertTicket) (int64, error) {
	h := a.h
	var existing int64
	err := h.db.QueryRow(ctx, `SELECT id FROM tickets WHERE created_by = ? ORDER BY id LIMIT 1`, alertCreator(t.AlertID)).Scan(&existing)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	priority := t.Priority
	if _, known := slaHours[priority]; !known {
		priority = "medium"
	}
	device := jsbind.Null
	if t.DeviceID != "" {
		device = jsbind.String(t.DeviceID)
	}
	cell, err := createTicket(ctx, h.db, newTicket{
		Title:       jsbind.String(t.Title),
		Description: jsbind.String(t.Description),
		Priority:    jsbind.String(priority),
		Category:    jsbind.String("general"),
		DeviceID:    device,
		CreatedBy:   jsbind.String(alertCreator(t.AlertID)),
		AssignedTo:  jsbind.Null,
		SLADueAt:    jsbind.String(h.slaDue(priority)),
		Source:      sourceStaff,
	})
	if err != nil {
		return 0, err
	}
	details := "Ticket #" + number(cell) + ": " + t.Title + " (by " + alertCreator(t.AlertID) + " of rule #" + t.RuleID + " " + t.RuleName + ")"
	if h.d.Audit != nil {
		_ = h.d.Audit.Write(ctx, 0, "ticket_created", details, "")
	}
	h.emitCtx(ctx, integrations.TicketCreated, cell.Value(), "alert", nil)
	h.log.Info("#" + number(cell) + " opened by alert rule #" + t.RuleID)
	return idOf(cell), nil
}
