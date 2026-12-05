package integrations

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/recordings"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// eachWithSignal runs fn on SQLite and PostgreSQL with the signal
// server's handle on the same database, the console's tables, the
// integrations' and the recordings' tables.
func eachWithSignal(t *testing.T, fn func(t *testing.T, sdb *store.DB, gdb db.Database)) {
	storetest.Each(t, func(t *testing.T, sdb *store.DB) {
		gdb := storetest.GoServer(t, sdb)
		ctx := context.Background()
		if err := sdb.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := Ensure(ctx, sdb); err != nil {
			t.Fatal(err)
		}
		if err := recordings.Ensure(ctx, sdb); err != nil {
			t.Fatal(err)
		}
		fn(t, sdb, gdb)
	})
}

// queued are the events in the queue by key.
func queued(t *testing.T, sdb *store.DB) map[string]Event {
	t.Helper()
	rows, err := sdb.Query(context.Background(), `SELECT dedupe_key, body FROM integration_events WHERE dedupe_key IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]Event{}
	for rows.Next() {
		var key, body string
		if err := rows.Scan(&key, &body); err != nil {
			t.Fatal(err)
		}
		var ev Event
		if err := json.Unmarshal([]byte(body), &ev); err != nil {
			t.Fatal(err)
		}
		out[key] = ev
	}
	return out
}

func startSession(t *testing.T, gdb db.Database, s *db.PeerConnectionSession) string {
	t.Helper()
	id, err := gdb.StartPeerConnectionSession(s)
	if err != nil || id == 0 {
		t.Fatalf("start session: %d %v", id, err)
	}
	return itoa(id)
}

// wantData checks every field of a session event's data.
func wantData(t *testing.T, ev Event, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got := ev.Data[k]
		if f, ok := got.(float64); ok {
			if n, ok := v.(int); ok && f == float64(n) {
				continue
			}
		}
		if got != v {
			t.Errorf("%s %s: %s is %#v, want %#v", ev.Type, ev.Data["session_id"], k, got, v)
		}
	}
	if len(ev.Data) != len(want) {
		t.Errorf("%s %s: data %v, want exactly the fields %v", ev.Type, ev.Data["session_id"], ev.Data, want)
	}
}

// TestDirectSessionsEndInEveryWay: a session without a relay ends with a
// session.ended when the device reports it closed, when the device goes
// offline and when the next session of the same pair replaces it; a
// relayed one when its relay closes. Each carries the operator's address,
// the kind, how long it ran and why it ended, and each session has one
// start.
func TestDirectSessionsEndInEveryWay(t *testing.T) {
	eachWithSignal(t, func(t *testing.T, sdb *store.DB, gdb db.Database) {
		ctx := context.Background()
		c := &clock{t: time.Now()}
		s := newService(t, sdb, c, &audit{})

		closed := startSession(t, gdb, &db.PeerConnectionSession{HostID: "111111111", PeerID: "222222222", PeerName: "OPS-PC",
			PeerIP: "198.51.100.7", Username: "alice", Transport: "punch_hole", ConnKind: db.ConnKindOf(1)})
		offline := startSession(t, gdb, &db.PeerConnectionSession{HostID: "333333333", PeerID: "222222222", PeerName: "OPS-PC",
			PeerIP: "198.51.100.7", Transport: "punch_hole", ConnKind: db.ConnKindOf(0)})
		superseded := startSession(t, gdb, &db.PeerConnectionSession{HostID: "444444444", PeerID: "555555555",
			PeerIP: "203.0.113.9", Transport: "punch_hole", ConnKind: db.ConnKindOf(5)})
		relayed := startSession(t, gdb, &db.PeerConnectionSession{HostID: "666666666", PeerID: "222222222",
			PeerIP: "198.51.100.7", Transport: "request_relay", RelayUUID: "relay-1", ConnKind: db.ConnKindOf(2)})
		if err := gdb.(interface {
			SetConnectionSessionRelayVia(relayUUID, via string) error
		}).SetConnectionSessionRelayVia("relay-1", "node:n1"); err != nil {
			t.Fatal(err)
		}
		mustExec(t, sdb, `INSERT INTO recording_recordings (id, device_id, session_id, kind, source, format, state, started_ms, last_ms, storage)
			VALUES ('rec-1', '666666666', ?, 'screen', 'client', 'webm', 'recording', 1, 1, 'local')`, relayed)

		// the device reports the controller's session, then its close
		for _, a := range []*db.AuditConnection{
			{HostID: "111111111", PeerID: "222222222", Action: "connect", SessionID: "77"},
			{HostID: "111111111", Action: "close", SessionID: "77"},
		} {
			if err := gdb.InsertAuditConnection(a); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := gdb.EndPeerConnectionSessionsOfHosts([]string{"333333333"}); err != nil {
			t.Fatal(err)
		}
		// the next session of the pair after the debounce window
		mustExec(t, sdb, `UPDATE peer_connection_sessions SET started_at = ? WHERE id = ?`,
			sessionStamp(sdb, time.Now().Add(-3*time.Minute)), superseded)
		next := startSession(t, gdb, &db.PeerConnectionSession{HostID: "444444444", PeerID: "555555555", Transport: "punch_hole"})
		if next == superseded {
			t.Fatal("the late session reused the old one")
		}
		if err := gdb.EndPeerConnectionSessionByRelay("relay-1"); err != nil {
			t.Fatal(err)
		}

		if _, err := s.ForwardSessions(ctx); err != nil {
			t.Fatal(err)
		}
		got := queued(t, sdb)
		base := func(id, from, name, ip, user, transport, kind, relay, rec string) map[string]any {
			return map[string]any{"session_id": id, "from_id": from, "from_name": name, "from_ip": ip, "username": user,
				"transport": transport, "kind": kind, "relay": relay, "unattended": "no", "recording_id": rec}
		}
		ended := func(m map[string]any, reason string) map[string]any {
			out := map[string]any{"duration_s": 0, "reason": reason}
			for k, v := range m {
				out[k] = v
			}
			return out
		}
		cases := []struct {
			id, device, reason string
			data               map[string]any
		}{
			{closed, "111111111", "closed", base(closed, "222222222", "OPS-PC", "198.51.100.7", "alice", "punch_hole", "file", "", "")},
			{offline, "333333333", "host_offline", base(offline, "222222222", "OPS-PC", "198.51.100.7", "", "punch_hole", "remote", "", "")},
			{superseded, "444444444", "superseded", base(superseded, "555555555", "", "203.0.113.9", "", "punch_hole", "terminal", "", "")},
			{relayed, "666666666", "relay_closed", base(relayed, "222222222", "", "198.51.100.7", "", "request_relay", "port_forward", "node:n1", "rec-1")},
		}
		for _, tc := range cases {
			start, ok := got["session.started:"+tc.id]
			if !ok || start.Type != SessionStarted || start.Device == nil || start.Device.ID != tc.device {
				t.Errorf("session %s: start %+v", tc.id, start)
				continue
			}
			wantData(t, start, tc.data)
			end, ok := got["session.ended:"+tc.id]
			if !ok || end.Type != SessionEnded || end.Device == nil || end.Device.ID != tc.device {
				t.Errorf("session %s: end %+v", tc.id, end)
				continue
			}
			want := ended(tc.data, tc.reason)
			// the test's sessions run for a second or two, the replaced
			// one for its three minutes
			low, high := 0.0, 3.0
			if tc.reason == "superseded" {
				low, high = 170, 200
			}
			want["duration_s"] = end.Data["duration_s"]
			if d, ok := end.Data["duration_s"].(float64); !ok || d < low || d > high {
				t.Errorf("session %s ran %#v s, want %v to %v", tc.id, end.Data["duration_s"], low, high)
			}
			wantData(t, end, want)
		}
		// the new session is open and younger than the settle time
		if _, ok := got["session.started:"+next]; ok {
			t.Error("the open session's start went out before it settled")
		}
		if len(got) != 8 {
			t.Errorf("queued %d events, want 8: %v", len(got), keysOf(got))
		}

		// nothing again; the open one starts once it settled
		c.add(SessionSettle + time.Second)
		if _, err := s.ForwardSessions(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ForwardSessions(ctx); err != nil {
			t.Fatal(err)
		}
		got = queued(t, sdb)
		if _, ok := got["session.started:"+next]; !ok || len(got) != 9 {
			t.Errorf("after the settle time: %v", keysOf(got))
		}
		var events int
		_ = sdb.QueryRow(ctx, `SELECT COUNT(*) FROM integration_events`).Scan(&events)
		if events != 9 {
			t.Errorf("%d events in the queue, want 9", events)
		}
	})
}

// TestSessionStartsOnceWithItsRelay: a controller that asks for a direct
// connection and then for the relay makes one session with one start,
// which names the relay; a shell session the console vouched for is
// unattended and of its shell kind.
func TestSessionStartsOnceWithItsRelay(t *testing.T) {
	eachWithSignal(t, func(t *testing.T, sdb *store.DB, gdb db.Database) {
		ctx := context.Background()
		c := &clock{t: time.Now()}
		s := newService(t, sdb, c, &audit{})
		first := startSession(t, gdb, &db.PeerConnectionSession{HostID: "111111111", PeerID: "222222222", PeerIP: "198.51.100.7",
			Transport: "punch_hole", ConnKind: db.ConnKindOf(0)})
		if _, err := s.ForwardSessions(ctx); err != nil {
			t.Fatal(err)
		}
		again := startSession(t, gdb, &db.PeerConnectionSession{HostID: "111111111", PeerID: "222222222", PeerIP: "198.51.100.7",
			Transport: "request_relay", RelayUUID: "relay-2", ConnKind: db.ConnKindOf(0)})
		if again != first {
			t.Fatalf("the relay request made session %s besides %s", again, first)
		}
		if err := gdb.(interface {
			SetConnectionSessionRelayVia(relayUUID, via string) error
		}).SetConnectionSessionRelayVia("relay-2", "central"); err != nil {
			t.Fatal(err)
		}
		if err := gdb.MarkConnectionSessionKind("relay-3", "777777777", "terminal", "root-helper"); err != nil {
			t.Fatal(err)
		}
		c.add(SessionSettle)
		for i := 0; i < 2; i++ {
			if _, err := s.ForwardSessions(ctx); err != nil {
				t.Fatal(err)
			}
		}
		got := queued(t, sdb)
		if len(got) != 2 {
			t.Fatalf("queued %v, want one start of each session", keysOf(got))
		}
		wantData(t, got["session.started:"+first], map[string]any{"session_id": first, "from_id": "222222222", "from_name": "",
			"from_ip": "198.51.100.7", "username": "", "transport": "request_relay", "kind": "remote", "relay": "central",
			"unattended": "no", "recording_id": ""})
		for key, ev := range got {
			if key == "session.started:"+first {
				continue
			}
			if ev.Data["kind"] != "terminal" || ev.Data["unattended"] != "yes" || ev.Data["username"] != "root-helper" || ev.Device.ID != "777777777" {
				t.Errorf("shell session: %+v", ev.Data)
			}
		}
	})
}

// TestSessionsFromBeforeAreNotSent: rows that were there before the
// feed (an upgrade, seeded history) send nothing.
func TestSessionsFromBeforeAreNotSent(t *testing.T) {
	eachWithSignal(t, func(t *testing.T, sdb *store.DB, gdb db.Database) {
		mustExec(t, sdb, `INSERT INTO peer_connection_sessions (host_id, peer_id, transport) VALUES ('111111111', '222222222', 'punch_hole')`)
		s := newService(t, sdb, &clock{t: time.Now().Add(time.Hour)}, &audit{})
		if _, err := s.ForwardSessions(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := queued(t, sdb); len(got) != 0 {
			t.Fatalf("queued %v", keysOf(got))
		}
	})
}

func keysOf(m map[string]Event) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// sessionStamp is a time as the signal server's table takes it.
func sessionStamp(sdb *store.DB, t time.Time) any {
	if sdb.IsPostgres() {
		return t.UTC()
	}
	return t.UTC().Format(time.DateTime)
}
