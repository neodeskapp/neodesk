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

// ofType are the events of a type in the queue, in their order.
func ofType(t *testing.T, sdb *store.DB, ty Type) []Event {
	t.Helper()
	rows, err := sdb.Query(context.Background(), `SELECT body FROM integration_events WHERE type = ? ORDER BY id`, string(ty))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var body string
		_ = rows.Scan(&body)
		ev, _ := unmarshalEvent([]byte(body))
		out = append(out, ev)
	}
	return out
}

// TestSecurityEventsAreCappedPerTypeReasonAndAddress: a flood of one type
// and reason from one address queues one event a minute; another reason or
// type from it, or another address, isn't held back; an IPv6 address
// counts with its /64; the next event says how many were left out, and a
// key whose window ends with some left out and nothing after them sends a
// summary; many addresses together queue at most SecurityBudget a minute.
func TestSecurityEventsAreCappedPerTypeReasonAndAddress(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		ctx := context.Background()
		c := &clock{t: time.Unix(1_800_000_000, 0)}
		s := newService(t, sdb, c, &audit{})
		emit := func(ty Type, ip, reason string) bool {
			ok, err := s.EmitSecurity(ctx, Security{Type: ty, Address: ip, ClaimedID: "111111111", Reason: reason})
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		queuedNow := 0
		for i := 0; i < 50; i++ {
			if emit(SecurityKeyMismatch, "198.51.100.7", "uuid_mismatch") {
				queuedNow++
			}
		}
		if queuedNow != 1 {
			t.Fatalf("50 from one address and reason queued %d, want 1", queuedNow)
		}
		if !emit(SecurityKeyMismatch, "198.51.100.7", "key_mismatch") {
			t.Error("another reason from the address was held back")
		}
		if !emit(SecurityRateLimited, "198.51.100.7", "registration") {
			t.Error("another type from the address was held back")
		}
		if !emit(SecurityKeyMismatch, "203.0.113.9", "uuid_mismatch") {
			t.Error("another address was held back")
		}
		if !emit(SecurityAddressBlocked, "2001:db8:1:2::1", "ip_blocked") || emit(SecurityAddressBlocked, "2001:db8:1:2:ffff::9", "ip_blocked") {
			t.Error("two addresses of one /64 were not held together")
		}
		if !emit(SecurityAddressBlocked, "2001:db8:1:3::1", "ip_blocked") {
			t.Error("another /64 was held back")
		}
		// relay nodes count without an address: each node is its own key
		for _, node := range []string{"n1", "n2"} {
			if ok, _ := s.EmitSecurity(ctx, Security{Type: SecurityRelayRefused, NodeID: node, Reason: "node_no_ticket", Count: 3}); !ok {
				t.Errorf("the refusals of node %s were held back", node)
			}
		}
		// the next window: the key's next event says how many were left out
		c.add(SecurityWindow)
		if !emit(SecurityKeyMismatch, "198.51.100.7", "uuid_mismatch") {
			t.Fatal("the next window queued nothing")
		}
		evs := ofType(t, sdb, SecurityKeyMismatch)
		last := evs[len(evs)-1]
		if last.Data["suppressed"] != float64(49) || last.Data["from_ip"] != "198.51.100.7" || last.Data["claimed_id"] != "111111111" {
			t.Errorf("the next event of the key: %v, want suppressed 49", last.Data)
		}
		if last.Device != nil {
			t.Errorf("a claimed ID became the event's device: %+v", last.Device)
		}
		if _, has := evs[0].Data["suppressed"]; has {
			t.Errorf("the first event says something was left out: %v", evs[0].Data)
		}
		if _, has := evs[0].Data["count"]; has {
			t.Errorf("a count nobody counted: %v", evs[0].Data)
		}
		// the /64 had one left out and nothing came after: its summary
		// after its window
		c.add(SecurityWindow)
		s.FlushSecurity(ctx, false)
		blocked := ofType(t, sdb, SecurityAddressBlocked)
		if len(blocked) != 3 || blocked[2].Data["suppressed"] != float64(1) || blocked[2].Data["reason"] != "ip_blocked" {
			t.Errorf("the summary of the /64: %+v", blocked)
		}
		// many addresses: the budget of the window
		c.add(SecurityWindow)
		for i := 0; i < SecurityBudget+100; i++ {
			emit(SecurityRelayRefused, "10.0."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250), "unknown_session")
		}
		if n := countType(t, sdb, SecurityRelayRefused); n != SecurityBudget+2 {
			t.Errorf("%d addresses queued %d, want the budget of %d", SecurityBudget+100, n-2, SecurityBudget)
		}
		// the ones left out by the budget go out as summaries later, within
		// the next window's budget
		c.add(SecurityWindow)
		s.FlushSecurity(ctx, false)
		if n := countType(t, sdb, SecurityRelayRefused); n != SecurityBudget+102 {
			t.Errorf("after the summaries %d, want %d", n-2, SecurityBudget+100)
		}
	})
}

// TestOneShotSecurityEventsAreNotCapped: a new device and a waiting join
// request go out each time, also past the budget, and once per key.
func TestOneShotSecurityEventsAreNotCapped(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		ctx := context.Background()
		s := newService(t, sdb, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		for i := 0; i < SecurityBudget+10; i++ {
			s.EmitSecurity(ctx, Security{Type: SecurityRelayRefused, Address: "10.1." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250), Reason: "x"})
		}
		for i := 0; i < 3; i++ {
			ok, err := s.EmitSecurity(ctx, Security{Type: SecurityNewDevice, DeviceID: "22222222" + strconv.Itoa(i), Key: "security.new_device:" + strconv.Itoa(i)})
			if !ok || err != nil {
				t.Fatalf("new device %d past the budget: %v %v", i, ok, err)
			}
		}
		s.EmitSecurity(ctx, Security{Type: SecurityNewDevice, DeviceID: "222222220", Key: "security.new_device:0"})
		if n := countType(t, sdb, SecurityNewDevice); n != 3 {
			t.Errorf("%d new device events, want 3 (one per key)", n)
		}
	})
}

// TestSecurityEventsAsTheQueueHoldsThem: what the signal and relay servers
// publish becomes security.* with every field, the IDs they name claimed;
// events of a kind the integrations don't know are dropped; a new device
// carries its device, a waiting join request how long it waited.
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
		node, ok := s.translate(ctx, events.Event{Type: events.EventSecurity, Data: map[string]string{
			"kind": "relay_refused", "reason": "node_no_ticket", "node_id": "n1", "count": "4"}})
		if !ok || node.Data["count"] != int64(4) || node.Data["from_ip"] != "" || node.Data["node_id"] != "n1" {
			t.Errorf("a relay node's refusals: %v %v", ok, node.Data)
		}
		s.EmitSecurity(ctx, Security{Type: SecurityNewDevice, DeviceID: "222222222", Subject: "OFFICE-PC", Reason: "new_device", Key: "k1"})
		s.EmitSecurity(ctx, Security{Type: SecurityJoinRequestWaiting, ClaimedID: "333333333", Subject: "LAN-PC", Reason: "join_request", WaitingS: 3720, Key: "k2"})
		s.EmitSecurity(ctx, Security{Type: SecurityDeviceTokenRefused, Address: "203.0.113.9", Count: 10, Reason: "limit_reached"})

		got := byType(t, sdb)
		for _, ty := range []Type{SecurityAddressBlocked, SecurityBannedDevice, SecurityKeyMismatch, SecurityRateLimited, SecurityRelayRefused} {
			ev, ok := got[ty]
			if !ok || ev.Device != nil {
				t.Errorf("%s: %+v", ty, ev)
				continue
			}
			want := map[string]any{"from_ip": "198.51.100.7", "reason": "why_" + string(ty)[len("security."):], "claimed_id": "111111111"}
			if ty == SecurityRelayRefused {
				want["node_id"] = ""
			}
			wantData(t, ev, want)
		}
		dev := got[SecurityNewDevice]
		if dev.Device == nil || dev.Device.ID != "222222222" || dev.Subject != "OFFICE-PC" {
			t.Errorf("new device: %+v", dev)
		}
		wantData(t, dev, map[string]any{"from_ip": "", "reason": "new_device", "claimed_id": ""})
		join := got[SecurityJoinRequestWaiting]
		if join.Device != nil {
			t.Errorf("a join request's ID became the event's device: %+v", join.Device)
		}
		wantData(t, join, map[string]any{"from_ip": "", "reason": "join_request", "claimed_id": "333333333", "waiting_s": 3720})
		wantData(t, got[SecurityDeviceTokenRefused], map[string]any{"from_ip": "203.0.113.9", "reason": "limit_reached", "claimed_id": "", "count": 10})
	})
}
