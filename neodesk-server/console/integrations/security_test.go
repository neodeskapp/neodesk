package integrations

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/events"
)

func countType(t *testing.T, sdb *store.DB, ty Type) int {
	t.Helper()
	var n int
	if err := sdb.QueryRow(context.Background(), `SELECT COUNT(*) FROM integration_events WHERE type = ?`, string(ty)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSecurityEventsAreCappedPerAddress: a flood of one kind from one
// address queues one event a minute, and the next one says how many were
// left out; another address isn't held back by it; many addresses
// together queue at most SecurityBudget a minute.
func TestSecurityEventsAreCappedPerAddress(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		ctx := context.Background()
		c := &clock{t: time.Unix(1_800_000_000, 0)}
		s := newService(t, sdb, c, &audit{})
		mismatch := func(ip string) bool {
			return s.EmitSecurity(ctx, Security{Type: SecurityKeyMismatch, Address: ip, DeviceID: "111111111", Reason: "key_mismatch"})
		}
		queuedNow := 0
		for i := 0; i < 50; i++ {
			if mismatch("198.51.100.7") {
				queuedNow++
			}
		}
		if queuedNow != 1 || countType(t, sdb, SecurityKeyMismatch) != 1 {
			t.Fatalf("50 from one address queued %d (%d in the queue), want 1", queuedNow, countType(t, sdb, SecurityKeyMismatch))
		}
		if !mismatch("203.0.113.9") {
			t.Fatal("another address was held back")
		}
		// another kind from the flooding address is its own
		if !s.EmitSecurity(ctx, Security{Type: SecurityRateLimited, Address: "198.51.100.7", Reason: "registration"}) {
			t.Fatal("another kind from the same address was held back")
		}
		c.add(SecurityWindow)
		if !mismatch("198.51.100.7") {
			t.Fatal("the next window queued nothing")
		}
		rows, err := sdb.Query(ctx, `SELECT body FROM integration_events WHERE type = ? ORDER BY id`, string(SecurityKeyMismatch))
		if err != nil {
			t.Fatal(err)
		}
		var last Event
		for rows.Next() {
			var body string
			_ = rows.Scan(&body)
			last, _ = unmarshalEvent([]byte(body))
		}
		rows.Close()
		if last.Data["suppressed"] != float64(49) || last.Data["from_ip"] != "198.51.100.7" {
			t.Errorf("the next event of the address: %v, want suppressed 49", last.Data)
		}

		// many addresses: the budget of the window
		c.add(SecurityWindow)
		for i := 0; i < SecurityBudget+100; i++ {
			s.EmitSecurity(ctx, Security{Type: SecurityAddressBlocked, Address: "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Reason: "ip_blocked"})
		}
		if n := countType(t, sdb, SecurityAddressBlocked); n != SecurityBudget {
			t.Errorf("%d addresses queued %d, want the budget of %d", SecurityBudget+100, n, SecurityBudget)
		}
	})
}

// TestSecurityEventsAsTheQueueHoldsThem: what the signal and relay
// servers publish becomes security.* with every field, events of a kind
// the integrations don't know are dropped, and a lockout or new device
// from the console carries its account or device.
func TestSecurityEventsAsTheQueueHoldsThem(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		ctx := context.Background()
		s := newService(t, sdb, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		for _, kind := range []string{"address_blocked", "banned_device", "key_mismatch", "rate_limited", "relay_refused"} {
			out, ok := s.translate(ctx, events.Event{Type: events.EventSecurity, Data: map[string]string{
				"kind": kind, "ip": "198.51.100.7", "device_id": "111111111", "reason": "why_" + kind}})
			if !ok {
				t.Fatalf("%s was not taken", kind)
			}
			s.Emit(ctx, out)
		}
		if _, ok := s.translate(ctx, events.Event{Type: events.EventSecurity, Data: map[string]string{"kind": "something_new", "ip": "1.2.3.4"}}); ok {
			t.Error("an unknown kind was taken")
		}
		s.EmitSecurity(ctx, Security{Type: SecuritySignInLockout, Account: "alice", Count: 10, Reason: "account", Subject: "alice"})
		s.EmitSecurity(ctx, Security{Type: SecurityNewDevice, DeviceID: "222222222", Subject: "OFFICE-PC", Reason: "new_device"})
		s.EmitSecurity(ctx, Security{Type: SecurityDeviceTokenRefused, Address: "203.0.113.9", Count: 10, Reason: "limit_reached"})

		got := byType(t, sdb)
		for _, ty := range []Type{SecurityAddressBlocked, SecurityBannedDevice, SecurityKeyMismatch, SecurityRateLimited, SecurityRelayRefused} {
			ev, ok := got[ty]
			if !ok || ev.Device == nil || ev.Device.ID != "111111111" {
				t.Errorf("%s: %+v", ty, ev)
				continue
			}
			wantData(t, ev, map[string]any{"from_ip": "198.51.100.7", "reason": "why_" + string(ty)[len("security."):],
				"account": "", "count": 0, "suppressed": 0})
		}
		lock := got[SecuritySignInLockout]
		if lock.Device != nil || lock.Subject != "alice" {
			t.Errorf("lockout: %+v", lock)
		}
		wantData(t, lock, map[string]any{"from_ip": "", "reason": "account", "account": "alice", "count": 10, "suppressed": 0})
		dev := got[SecurityNewDevice]
		if dev.Device == nil || dev.Device.ID != "222222222" || dev.Subject != "OFFICE-PC" {
			t.Errorf("new device: %+v", dev)
		}
		wantData(t, got[SecurityDeviceTokenRefused], map[string]any{"from_ip": "203.0.113.9", "reason": "limit_reached", "account": "",
			"count": 10, "suppressed": 0})
	})
}
