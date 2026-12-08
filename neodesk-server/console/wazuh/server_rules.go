package wazuh

import (
	"context"
	"encoding/json"
	"sync/atomic"
)

// Responses on the server itself (PLAN D4): an alert of NeoDesk's
// correlation rules about this installation's own events never raises a
// NeoDesk alert (W67), but two of them may act on the server: many
// failed sign-ins from one address (117900) ban the address, and many
// devices deleted or banned by one API token (117902) propose to revoke
// the token. Only a live alert counts, once, when it is first stored.

// ServerRules are the correlation rules a rule on the server acts on.
var ServerRules = map[string]bool{"117900": true, "117902": true}

// ServerAlert is such an alert as it was stored.
type ServerAlert struct {
	ConnectionID string
	RowID        int64
	RuleID       string
	Description  string
	Data         json.RawMessage
}

// Actor reads the alert's actor from its data (neodesk.actor).
func (a ServerAlert) Actor() (kind, id, name, ip string) {
	var d struct {
		NeoDesk struct {
			Actor struct {
				Kind string `json:"kind"`
				ID   string `json:"id"`
				Name string `json:"name"`
				IP   string `json:"ip"`
			} `json:"actor"`
		} `json:"neodesk"`
	}
	_ = json.Unmarshal(a.Data, &d)
	return d.NeoDesk.Actor.Kind, d.NeoDesk.Actor.ID, d.NeoDesk.Actor.Name, d.NeoDesk.Actor.IP
}

type serverHook struct {
	fn atomic.Pointer[func(context.Context, ServerAlert)]
}

// SetServerResponder names who acts on these alerts (the console); nil
// for nobody.
func (s *Service) SetServerResponder(fn func(context.Context, ServerAlert)) {
	if fn == nil {
		s.server.fn.Store(nil)
		return
	}
	s.server.fn.Store(&fn)
}

func (s *Service) serverAlert(ctx context.Context, a ServerAlert) {
	if fn := s.server.fn.Load(); fn != nil {
		(*fn)(context.WithoutCancel(ctx), a)
	}
}
