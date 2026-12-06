package db

import (
	"strconv"
	"strings"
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

// A connection session is one connection attempt of a controller to a
// device. Its identity: the row's id, which signal hands the device in the
// ControlledContext of PunchHole, RequestRelay and FetchLocalAddr as
// conn_audit_ref ("nds:<id>", ConnAuditRef), and which the device sends
// back in its first report of the connection (POST /api/audit/conn,
// action "new") with its own connection id (conn_id); the row keeps that
// as device_conn_id, and the device's later reports of the connection (how
// it was let in, its close) find the row by it. A device without the
// field (an older client) is matched by the controller, the controller's
// session id and the time, one row at most.

// ConnAuditRef is the conn_audit_ref signal hands a device for session id.
func ConnAuditRef(id int64) string { return "nds:" + strconv.FormatInt(id, 10) }

// sessionOfRef is the session id of a conn_audit_ref, 0 for another one.
func sessionOfRef(ref string) int64 {
	n, ok := strings.CutPrefix(strings.TrimSpace(ref), "nds:")
	if !ok {
		return 0
	}
	id, err := strconv.ParseInt(n, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// SameAttempt reports whether a PunchHole or RequestRelay (with relay
// uuid relay, "" for a PunchHole) at now belongs to the open session of
// the same controller and device that started at started: a retry or the
// fall-back to the relay of an attempt the device hasn't confirmed yet
// (connected is the row's device_conn_id) and that has no relay of its own,
// within ConnectionSessionDebounce. A second connection of the pair is a
// session of its own.
func SameAttempt(started time.Time, rowRelay, connected, relay string, now time.Time) bool {
	if connected != "" || started.IsZero() || !started.After(now.Add(-ConnectionSessionDebounce)) {
		return false
	}
	return relay == "" || rowRelay == ""
}

// ConnectionReport is what a device's report of a connection (POST
// /api/audit/conn) says about its session, as both listeners read it.
type ConnectionReport struct {
	HostID    string
	Action    string
	SessionID string
	// ConnID is the device's own id of the connection; AuditRef the
	// conn_audit_ref signal gave it.
	ConnID   string
	AuditRef string
	// PrimaryAuth is how the device let the connection in (the client's
	// ConnAuditPrimaryAuth): 1 a click, 2 the temporary password, 3 the
	// permanent password, 4 a switch of sides; 0 when the report says
	// nothing.
	PrimaryAuth int
}

// Unattended values of a connection session (unattended): yes when the
// server vouched for the caller or the device's report says nobody had to
// let it in (the permanent password), no when the report says a person
// did (a click, a switch of sides), "" when nothing says.
const (
	UnattendedYes = "yes"
	UnattendedNo  = "no"
)

// unattendedOf is what PrimaryAuth says, "" for nothing.
func unattendedOf(primaryAuth int) string {
	switch primaryAuth {
	case 1, 4:
		return UnattendedNo
	case 3:
		return UnattendedYes
	}
	return ""
}

// SessionExec runs a statement with "?" placeholders and returns how many
// rows it changed.
type SessionExec func(query string, args ...any) (int64, error)

// SessionStamp is a time as the session table takes it: the text SQLite
// stores, a time for PostgreSQL. Every write of a session's times takes
// the server's clock, so a duration is the difference of one clock.
func SessionStamp(postgres bool, t time.Time) any {
	if postgres {
		return t.UTC()
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

// ApplyConnectionReport changes the connection session a device's report
// belongs to, after the report was stored in audit_connections: the first
// report binds the session to the device's connection, the report of how
// the device let it in sets unattended unless something said so before,
// and a close ends it at now. A close the device's connection id doesn't
// match (an older client) ends the newest open session of the controller
// that started before the controller's report, one at most.
func ApplyConnectionReport(exec SessionExec, postgres bool, r ConnectionReport, now time.Time) error {
	conn := strings.TrimSpace(r.ConnID)
	if conn == "0" {
		conn = ""
	}
	if id := sessionOfRef(r.AuditRef); id > 0 && conn != "" && r.Action != "close" {
		if _, err := exec(`UPDATE peer_connection_sessions SET device_conn_id = ? WHERE id = ? AND host_id = ? AND device_conn_id = ''`,
			conn, id, r.HostID); err != nil {
			return err
		}
	}
	if u := unattendedOf(r.PrimaryAuth); u != "" && conn != "" {
		if _, err := exec(`UPDATE peer_connection_sessions SET unattended = ? WHERE host_id = ? AND device_conn_id = ? AND unattended = ''`,
			u, r.HostID, conn); err != nil {
			return err
		}
	}
	if !EndsSession(r.Action, r.SessionID) {
		return nil
	}
	stamp := SessionStamp(postgres, now)
	if conn != "" {
		n, err := exec(`UPDATE peer_connection_sessions SET ended_at = ?, end_reason = ?
			WHERE host_id = ? AND device_conn_id = ? AND ended_at IS NULL`, stamp, SessionEndClosed, r.HostID, conn)
		if err != nil || n > 0 {
			return err
		}
	}
	_, err := exec(endSessionOnCloseSQL, stamp, SessionEndClosed, r.HostID, r.SessionID, r.HostID)
	return err
}

// endSessionOnCloseSQL ends the session of a close report from a device
// that didn't bind it (no conn_audit_ref): the newest open session of the
// controller the device's earlier report of the same controller session
// names, that started before that report and was never bound. Arguments:
// the end time, the reason, the device ID, the session id, the device ID.
const endSessionOnCloseSQL = `UPDATE peer_connection_sessions SET ended_at = ?, end_reason = ?
 WHERE ended_at IS NULL AND id = (
	SELECT s.id FROM peer_connection_sessions s
	JOIN (SELECT peer_id, created_at FROM audit_connections
	      WHERE host_id = ? AND session_id = ? AND peer_id <> '' AND action <> 'close'
	      ORDER BY id DESC LIMIT 1) a
	  ON s.peer_id = a.peer_id AND s.started_at <= a.created_at
	WHERE s.host_id = ? AND s.ended_at IS NULL AND s.device_conn_id = ''
	ORDER BY s.started_at DESC, s.id DESC LIMIT 1)`

// Why a connection session ended (end_reason): the device reported it
// closed, its relay closed, the device went offline, or the next session
// of the same device and controller replaced it. Rows ended before the
// column existed have "".
const (
	SessionEndClosed      = "closed"
	SessionEndRelayClosed = "relay_closed"
	SessionEndHostOffline = "host_offline"
	SessionEndSuperseded  = "superseded"
)

// Which events of a connection session the integrations queued
// (reported): none yet, the start, or the start and the end. A row the
// signal server or a shell session adds starts at SessionReportedNone. The
// column's default is SessionReportedStart: a row an older server writes
// during a rolling upgrade, or one that was open when the column came,
// sends its end without a start. Rows that had ended by then were set to
// SessionReportedAll once and are never sent; history pruning keeps every
// row that is open or has an event to send.
const (
	SessionReportedNone  = 0
	SessionReportedStart = 1
	SessionReportedAll   = 2
)

// ConnKindOf names the ConnType a controller sends with PunchHole and
// RequestRelay: remote, file, port_forward (RDP is a port forward to
// 3389), camera or terminal; "" for a value it doesn't know.
func ConnKindOf(connType int32) string {
	switch connType {
	case 0:
		return "remote"
	case 1:
		return "file"
	case 2, 3:
		return "port_forward"
	case 4:
		return "camera"
	case 5:
		return "terminal"
	}
	return ""
}

// EndsSession reports whether an audit report of a connection closes a
// session: action "close" with a session id.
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
	// ConnKind is what the controller asked for (ConnKindOf), stored
	// with a new row; it is not in the answers of the sessions list.
	ConnKind string `json:"-"`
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
