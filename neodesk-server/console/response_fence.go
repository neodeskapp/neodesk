package console

import (
	"context"
	"database/sql"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
	"github.com/neodeskapp/neodesk/neodesk-server/logging"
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

// AddressBanRequest is a ban the rule on the server itself asks the API
// server for; AddressBanResult what became of it.
type AddressBanRequest struct {
	IP         string
	Minutes    int
	Source     string
	SourceName string
	Alert      string
	Protected  []string
}

type AddressBanResult struct {
	Outcome string
	Reason  string
}

type addressBannerHook struct {
	fn atomic.Pointer[func(AddressBanRequest) AddressBanResult]
}

// SetAddressBanner names who bans addresses (the API server's
// blocklist); nil for nobody, which bans nothing.
func (s *Server) SetAddressBanner(fn func(AddressBanRequest) AddressBanResult) {
	if fn == nil {
		s.banner.fn.Store(nil)
		return
	}
	s.banner.fn.Store(&fn)
}

// ServerAlert acts on a correlation alert about this installation's own
// events (wazuh.ServerRules): many failed sign-ins from one address ban
// it while the rule is switched on, never an address of a signed-in
// administrator's session; many devices deleted or banned by one API
// token propose to revoke the token, which a person confirms by revoking
// it, never NeoDesk by itself.
func (s *Server) ServerAlert(ctx context.Context, a wazuh.ServerAlert) {
	kind, id, name, ip := a.Actor()
	alert := "Wazuh alert of rule " + a.RuleID + " (" + a.Description + ")"
	switch a.RuleID {
	case "117900":
		f := alerts.ReadResponseFence(ctx, s.deps.Store)
		fn := s.banner.fn.Load()
		if !f.BanFailedSignins || fn == nil || ip == "" {
			return
		}
		res := (*fn)(AddressBanRequest{IP: ip, Minutes: f.BanMinutes, Source: "wazuh:117900",
			SourceName: "Ban after many failed sign-ins", Alert: alert, Protected: s.adminSessionAddresses(ctx)})
		_ = s.serverAudit(ctx, "address_banned_by_rule", "Address "+ip+" "+res.Outcome+" by the rule on many failed sign-ins: "+res.Reason+"; "+alert)
	case "117902":
		if kind != "api_token" || id == "" {
			return
		}
		if _, err := s.deps.Store.Exec(ctx, `INSERT INTO device_response_auto (created_at, device_id, org_id, kind, source, source_name, account,
			alert, outcome, reason, action_id, until) VALUES (?, '', '', 'token_revoke', 'wazuh:117902', ?, 'system', ?, 'proposed', ?, ?, '')`,
			time.Now().UTC().Format(time.RFC3339Nano), "Revoke an API token after many deleted or banned devices", alert,
			"API token "+name+" deleted or banned many devices: revoke it if that wasn't meant", "token:"+id); err != nil {
			logging.Logf("console", "WARN: the proposal to revoke API token %s: %v", id, err)
		}
		_ = s.serverAudit(ctx, "token_revoke_proposed", "Proposed to revoke API token "+id+" ("+name+"): "+alert)
		if in := s.deps.Integrations; in != nil {
			in.Emit(ctx, integrations.Event{Type: integrations.AlertRaised, Subject: "Revoke API token " + name + "?",
				Link: "/automation?tab=responses", Data: map[string]any{"severity": "critical", "metric": "token_revoke_proposed",
					"message": "API token " + name + " deleted or banned many devices. Revoke it if that wasn't meant.", "token_id": id}})
		}
	}
}

// adminSessionAddresses are the addresses of the open sessions of the
// accounts that may change the server's settings (server.config).
func (s *Server) adminSessionAddresses(ctx context.Context) []string {
	db := s.deps.Store
	rows, err := db.Query(ctx, `SELECT p.ip_address, u.role FROM panel_sessions p JOIN users u ON u.id = p.user_id
		WHERE `+db.Pick("p.is_active = 1 AND p.expires_at > ?", "p.is_active AND p.expires_at > to_timestamp(? / 1000.0)")+` AND p.ip_address <> ''`,
		time.Now().UnixMilli())
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip, role sql.NullString
		if rows.Scan(&ip, &role) != nil || !ip.Valid {
			continue
		}
		if s.deps.Access != nil {
			if ok, err := s.deps.Access.RoleHasEffectivePermission(ctx, role.String, "server.config"); err != nil || !ok {
				continue
			}
		}
		out = append(out, ip.String)
	}
	return out
}
