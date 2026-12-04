package db

import (
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

const (
	// ConnectionSessionDebounce is how long a repeated PunchHole/RequestRelay
	// for the same host+peer reuses an open session instead of inserting another.
	ConnectionSessionDebounce = 2 * time.Minute

	// DefaultConnectionSessionRetentionDays keeps session rows for Metrics history.
	DefaultConnectionSessionRetentionDays = 90
)

// EndSessionOnCloseSQL ends the open connection session a device reported
// closed (POST /api/audit/conn with action "close"). The close report names
// only the device and the controller's session id; the device's earlier
// report of the same session id carries the controller's ID. Only sessions
// that started by that report end, so a newer connection of the same
// controller stays open. Arguments: the device ID, the session id, the
// device ID again. The placeholders are "?" (PostgreSQL: $1, $2, $3).
const EndSessionOnCloseSQL = `UPDATE peer_connection_sessions SET ended_at = CURRENT_TIMESTAMP
 WHERE ended_at IS NULL AND id IN (
	SELECT s.id FROM peer_connection_sessions s
	JOIN (SELECT peer_id, created_at FROM audit_connections
	      WHERE host_id = ? AND session_id = ? AND peer_id <> '' AND action <> 'close'
	      ORDER BY id DESC LIMIT 1) a
	  ON s.peer_id = a.peer_id AND s.started_at <= a.created_at
	WHERE s.host_id = ? AND s.ended_at IS NULL)`

// EndsSession reports whether an audit report of a connection closes a
// session EndSessionOnCloseSQL can find: action "close" with a session id.
func EndsSession(action, sessionID string) bool {
	return action == "close" && sessionID != "" && sessionID != "0"
}

// PeerConnectionSession is a server-observed remote-control attempt.
// Started from signal (PunchHole / RequestRelay). It ends when its relay
// closes, when the device reports the connection closed (POST
// /api/audit/conn with action "close"), when the device goes offline, or
// when the next session of the same device and controller starts.
type PeerConnectionSession struct {
	ID              int64       `json:"id"`
	HostID          string      `json:"host_id"`
	PeerID          string      `json:"peer_id"`
	PeerName        string      `json:"peer_name,omitempty"`
	PeerIP          string      `json:"peer_ip,omitempty"`
	Username        string      `json:"username,omitempty"`
	Transport       string      `json:"transport"`
	RelayUUID       string      `json:"relay_uuid,omitempty"`
	StartedAt       httpx.Time  `json:"started_at"`
	EndedAt         *httpx.Time `json:"ended_at,omitempty"`
	DurationSeconds *int64      `json:"duration_seconds,omitempty"`
	Source          string      `json:"source"`
	// RelayVia is how the session was relayed: "direct", "central", "lan",
	// "node:<node id>" or "nodes:<a>,<b>"; "" when not recorded.
	RelayVia string `json:"relay_via,omitempty"`
	// Kind is "terminal" or "files" for a session a device without a
	// desktop let in after the server vouched for it (A284), "" otherwise.
	Kind   string `json:"kind,omitempty"`
	Active bool   `json:"active"`
}

// FillDerived sets Active and DurationSeconds from StartedAt/EndedAt.
func (s *PeerConnectionSession) FillDerived() {
	if s == nil {
		return
	}
	s.Active = s.EndedAt == nil
	if s.EndedAt != nil && !s.StartedAt.IsZero() {
		sec := int64(s.EndedAt.Sub(s.StartedAt.Time).Seconds())
		if sec < 0 {
			sec = 0
		}
		s.DurationSeconds = &sec
	} else if s.Active && !s.StartedAt.IsZero() {
		sec := int64(time.Since(s.StartedAt.Time).Seconds())
		if sec < 0 {
			sec = 0
		}
		s.DurationSeconds = &sec
	}
}
