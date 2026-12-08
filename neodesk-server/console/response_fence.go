package console

import (
	"context"
	"strconv"
	"sync/atomic"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
)

// The response actions of "Wazuh alert" rules go to the API server's
// automatic responses, which the main package connects once both run
// (SetRuleResponder). Until then, and without an API server, a rule's
// actions are not taken.

type ruleResponderHook struct {
	fn atomic.Pointer[func(context.Context, alerts.RuleResponse)]
}

func (h *ruleResponderHook) respond(ctx context.Context, r alerts.RuleResponse) {
	if fn := h.fn.Load(); fn != nil {
		(*fn)(ctx, r)
	}
}

// SetRuleResponder names who takes the rules' response actions; nil for
// nobody.
func (s *Server) SetRuleResponder(fn func(context.Context, alerts.RuleResponse)) {
	if fn == nil {
		s.ruleResponder.fn.Store(nil)
		return
	}
	s.ruleResponder.fn.Store(&fn)
}

// ResponseFence is the fence in force now.
func (s *Server) ResponseFence() alerts.ResponseFence {
	return alerts.ReadResponseFence(context.Background(), s.deps.Store)
}

// ResponseCapHit raises the alert of a cap of automatic actions that was
// hit (group isolation or actions): an alert.raised about the device,
// which no workflow trigger takes (its kind is response_cap), and an
// audit entry is written by the API server with the refusal.
func (s *Server) ResponseCapHit(sourceName, source, deviceID, scope, group string, limit int) {
	in := s.deps.Integrations
	if in == nil {
		return
	}
	n := strconv.Itoa(limit)
	subject := "Automatic isolation stopped"
	message := sourceName + " reached its cap of " + n + " automatic isolations an hour; NeoDesk isolates no more devices for it within the hour."
	if scope == "installation" {
		message = "The installation reached its cap of " + n + " automatic isolations an hour; NeoDesk isolates no more devices by rule or workflow within the hour."
	}
	if group == "actions" {
		subject = "Automatic actions stopped"
		message = sourceName + " reached its cap of " + n + " automatic actions an hour (end sessions, block, lock, message); NeoDesk takes no more of them for it within the hour."
		if scope == "installation" {
			message = "The installation reached its cap of " + n + " automatic actions an hour (end sessions, block, lock, message); NeoDesk takes no more of them by rule or workflow within the hour."
		}
	}
	ev := integrations.Event{Type: integrations.AlertRaised, Subject: subject, Link: integrations.AlertsLink(),
		Data: map[string]any{"severity": "critical", "message": message, "metric": "response_cap", "source": source,
			"source_name": sourceName, "scope": scope, "limit": limit, "group": group}}
	if deviceID != "" {
		ev.Device = &integrations.Device{ID: deviceID}
	}
	in.Emit(context.Background(), ev)
}
