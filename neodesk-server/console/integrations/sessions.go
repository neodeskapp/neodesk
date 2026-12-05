package integrations

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// The session feed turns the remote sessions the signal server records
// (peer_connection_sessions) into session.started and session.ended. The
// table says which of a session's events are queued (reported, see
// db.SessionReported*), so every way a session ends gives its event:
// the relay closed, the device reported the connection closed, the
// device went offline, or the next session of the same device and
// controller replaced it. Direct sessions end the same way as relayed
// ones.
//
// A session's start goes out once, SessionSettle after the signal server
// saw it or at its end, whichever comes first: a controller that tries
// a direct connection first and then the relay makes one row, and the
// start then names the transport and relay the session settled on.
//
// One instance hands them out (the session-events lease); each event's
// key (session.started:<id>, session.ended:<id>) keeps one from being
// queued twice when the lease moves.

// SessionSettle is how long after its first report a session's start
// waits for the relay.
const SessionSettle = 10 * time.Second

// sessionBatch is how many sessions one pass looks at.
const sessionBatch = 200

// The data of session events. The values are text except duration_s; a
// field is there also when it is empty.
const (
	// SessionKind values: what the controller asked for.
	SessionKindRemote      = "remote"
	SessionKindFile        = "file"
	SessionKindTerminal    = "terminal"
	SessionKindPortForward = "port_forward"
	SessionKindCamera      = "camera"
)

// sessionRow is a row of peer_connection_sessions as the feed reads it.
type sessionRow struct {
	id                                 int64
	host, peer, peerName, peerIP, user string
	transport, relayUUID, relayVia     string
	kind, connKind, endReason          string
	unattended, reported               int64
	started                            time.Time
	ended                              *time.Time
}

// sessionKind is the kind of a session: the shell kind a session to a
// device without a desktop was vouched for ("terminal", "files"), else
// what the controller asked for.
func sessionKind(r sessionRow) string {
	switch r.kind {
	case "terminal":
		return SessionKindTerminal
	case "files":
		return SessionKindFile
	}
	return r.connKind
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// sessionData is the data of a session's events.
func (s *Service) sessionData(ctx context.Context, r sessionRow) map[string]any {
	return map[string]any{
		"session_id":   strconv.FormatInt(r.id, 10),
		"from_id":      r.peer,
		"from_name":    r.peerName,
		"from_ip":      r.peerIP,
		"username":     r.user,
		"transport":    r.transport,
		"kind":         sessionKind(r),
		"relay":        r.relayVia,
		"unattended":   yesNo(r.unattended != 0),
		"recording_id": s.sessionRecording(ctx, r.id),
	}
}

// sessionRecording is the id of the recording of a session, "" for none.
func (s *Service) sessionRecording(ctx context.Context, session int64) string {
	var id sql.NullString
	if err := s.o.DB.QueryRow(ctx, `SELECT id FROM recording_recordings WHERE session_id = ? ORDER BY started_ms, id LIMIT 1`, session).Scan(&id); err != nil {
		return "" // none, or a console without recordings
	}
	return id.String
}

// SessionStartEvent is the session.started event of a session row.
func (s *Service) sessionStartEvent(ctx context.Context, r sessionRow) Event {
	sid := strconv.FormatInt(r.id, 10)
	return Event{Type: SessionStarted, OccurredAt: httpx.TimeOf(r.started), Device: &Device{ID: r.host},
		Link: DeviceLink(r.host), Data: s.sessionData(ctx, r), Key: "session.started:" + sid}
}

// sessionEndEvent is the session.ended event of a session row that ended.
func (s *Service) sessionEndEvent(ctx context.Context, r sessionRow) Event {
	sid := strconv.FormatInt(r.id, 10)
	data := s.sessionData(ctx, r)
	seconds := int64(r.ended.Sub(r.started) / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	data["duration_s"] = seconds
	data["reason"] = r.endReason
	return Event{Type: SessionEnded, OccurredAt: httpx.TimeOf(*r.ended), Device: &Device{ID: r.host},
		Link: DeviceLink(r.host), Data: data, Key: "session.ended:" + sid}
}

const sessionColumns = `id, host_id, peer_id, peer_name, peer_ip, username, transport, relay_uuid, relay_via,
	kind, conn_kind, end_reason, unattended, reported, started_at, ended_at`

// ForwardSessions queues the starts and ends of the sessions that are due
// and returns how many sessions it went through.
func (s *Service) ForwardSessions(ctx context.Context) (int, error) {
	rows, err := s.o.DB.Query(ctx, `SELECT `+sessionColumns+` FROM peer_connection_sessions
		WHERE reported = ? OR (reported = ? AND ended_at IS NOT NULL) ORDER BY id LIMIT ?`,
		db.SessionReportedNone, db.SessionReportedStart, sessionBatch)
	if err != nil {
		if missingTable(err) {
			return 0, nil // the signal server hasn't run on this database
		}
		return 0, err
	}
	var due []sessionRow
	for rows.Next() {
		var r sessionRow
		var started, ended any
		if err := rows.Scan(&r.id, &r.host, &r.peer, &r.peerName, &r.peerIP, &r.user, &r.transport, &r.relayUUID, &r.relayVia,
			&r.kind, &r.connKind, &r.endReason, &r.unattended, &r.reported, &started, &ended); err != nil {
			rows.Close()
			return 0, err
		}
		t, ok := sessionTime(started)
		if !ok {
			continue
		}
		r.started = t
		if t, ok := sessionTime(ended); ok {
			r.ended = &t
		}
		due = append(due, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	now := s.o.Now()
	n := 0
	for _, r := range due {
		reported := r.reported
		if reported == db.SessionReportedNone && (r.ended != nil || !r.started.After(now.Add(-SessionSettle))) {
			if _, err := s.emit(ctx, s.sessionStartEvent(ctx, r)); err != nil {
				return n, err
			}
			reported = db.SessionReportedStart
		}
		if r.ended != nil && reported == db.SessionReportedStart {
			if _, err := s.emit(ctx, s.sessionEndEvent(ctx, r)); err != nil {
				return n, err
			}
			reported = db.SessionReportedAll
		}
		if reported == r.reported {
			continue // waits for the relay
		}
		if _, err := s.o.DB.Exec(ctx, `UPDATE peer_connection_sessions SET reported = ? WHERE id = ? AND reported < ?`,
			reported, r.id, reported); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// PokeSessions says a session started or ended, so the feed looks soon.
func (s *Service) PokeSessions() {
	if s == nil {
		return
	}
	select {
	case s.sessionNudge <- struct{}{}:
	default:
	}
}

// RunSessionFeed runs ForwardSessions while held reports true (nil:
// always), every two seconds and when poked, until ctx ends.
func (s *Service) RunSessionFeed(ctx context.Context, held func() bool) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if held == nil || held() {
			for {
				n, err := s.ForwardSessions(ctx)
				if err != nil {
					s.logError("Forwarding the remote sessions:", err)
					break
				}
				if n < sessionBatch {
					break
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.sessionNudge:
		}
	}
}

// sessionTime reads a time column of the signal server's table: a time
// from PostgreSQL, the text SQLite stored (UTC without a zone).
func sessionTime(v any) (time.Time, bool) {
	var text string
	switch t := v.(type) {
	case time.Time:
		return t.UTC(), true
	case []byte:
		text = string(t)
	case string:
		text = t
	default:
		return time.Time{}, false
	}
	text = strings.TrimSpace(text)
	for _, layout := range []string{time.DateTime, time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00"} {
		if t, err := time.ParseInLocation(layout, text, time.UTC); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// missingTable reports whether err says a table isn't there.
func missingTable(err error) bool {
	m := fmt.Sprint(err)
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}
