package integrations

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

// Security events (security.*) say what the server refused or noticed:
// an address on the blocklist, a banned device trying to register, a
// device's key that doesn't match, a rate limit, a relay leg the relay
// refused, device tokens refused again and again, a new device, a join
// request that has waited long.
//
// The refusals come from outside, so one address can raise them as fast as
// it can send. Each is queued once per type, reason and address (an IPv6
// address by its /64) in SecurityWindow; the next one queued for that key
// says in "suppressed" how many were left out, and a key whose window ends
// with some left out and nothing after them sends one summary event with
// the count (FlushSecurity), so no count is lost. Over every key together
// at most SecurityBudget a window are queued, so many forged addresses
// can't fill the queue either. The budget and the windows are per process:
// each instance of a cluster has its own.
//
// A new device and a waiting join request are one event per item of the
// security alerts: they are not capped, and the alerts mark an item as
// told only once its event is queued.
//
// A device ID a request only claimed (the ID of a registration from a
// blocked address, of a key that doesn't match) goes into claimed_id; the
// event's device, and with it its organization, is set only for a device
// the server knows to be that device.

// The security events. A kind is the part after "security.".
const (
	// SecurityAddressBlocked: an address or device ID on the blocklist
	// tried to register.
	SecurityAddressBlocked Type = "security.address_blocked"
	// SecurityBannedDevice: a banned device tried to register.
	SecurityBannedDevice Type = "security.banned_device"
	// SecurityKeyMismatch: a device's key or uuid didn't match.
	SecurityKeyMismatch Type = "security.key_mismatch"
	// SecurityRateLimited: an address went past the registration limit.
	SecurityRateLimited Type = "security.rate_limited"
	// SecurityRelayRefused: the relay refused a leg.
	SecurityRelayRefused Type = "security.relay_refused"
	// SecurityNewDevice: a device got in without an admin's click (the
	// security alert "new device").
	SecurityNewDevice Type = "security.new_device"
	// SecurityJoinRequestWaiting: a join request has waited longer than
	// JoinRequestWaitingAfter.
	SecurityJoinRequestWaiting Type = "security.join_request_waiting"
	// SecurityDeviceTokenRefused: an address had device tokens refused
	// again and again.
	SecurityDeviceTokenRefused Type = "security.device_token_refused"
)

// JoinRequestWaitingAfter is how long a join request waits before it is a
// security event.
const JoinRequestWaitingAfter = time.Hour

// securityKinds are the kinds the signal and relay servers publish on
// the bus (events.EventSecurity).
var securityKinds = map[string]Type{
	"address_blocked": SecurityAddressBlocked, "banned_device": SecurityBannedDevice,
	"key_mismatch": SecurityKeyMismatch, "rate_limited": SecurityRateLimited, "relay_refused": SecurityRelayRefused,
}

// oneShot are the security events that are one per item: not capped.
func oneShot(t Type) bool { return t == SecurityNewDevice || t == SecurityJoinRequestWaiting }

// The cap of the security events.
const (
	SecurityWindow = time.Minute
	SecurityBudget = 600
	// maxSecurityKeys is how many keys the cap keeps apart; past it, the
	// keys whose window passed with nothing left out go first, and a new
	// key then counts in its type's overflow key.
	maxSecurityKeys = 20000
	// securityFlushEvery is how often the bridge sends the summaries of
	// keys whose window ended.
	securityFlushEvery = 10 * time.Second
)

// securityCap decides which security events are queued.
type securityCap struct {
	mu          sync.Mutex
	windowStart time.Time
	queued      int
	byKey       map[string]*capWindow
}

type capWindow struct {
	start      time.Time
	suppressed int
	// last is the newest event of the key, the template of its summary
	last Security
}

// capAddress is the part of an address the cap keys on: an IPv6 address
// by its /64, every other address as it is.
func capAddress(address string) string {
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() != nil {
		return address
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// capKey is the key of an event in the cap.
func capKey(sec Security) string {
	who := capAddress(sec.Address)
	switch {
	case who != "":
	case sec.NodeID != "":
		who = "node:" + sec.NodeID
	default:
		who = "id:" + sec.ClaimedID + sec.DeviceID
	}
	return string(sec.Type) + "|" + sec.Reason + "|" + who
}

// overflowKey is where an event counts when the cap can't keep its key.
func overflowKey(sec Security) string { return string(sec.Type) + "|overflow" }

// note counts an event and reports whether to queue it, with how many of
// its key were left out since the last one queued.
func (c *securityCap) note(sec Security, now time.Time) (ok bool, suppressed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey == nil {
		c.byKey = map[string]*capWindow{}
	}
	if now.Sub(c.windowStart) >= SecurityWindow {
		c.windowStart, c.queued = now, 0
	}
	key := capKey(sec)
	w := c.byKey[key]
	if w == nil && len(c.byKey) >= maxSecurityKeys {
		for k, old := range c.byKey {
			if old.suppressed == 0 && now.Sub(old.start) >= SecurityWindow {
				delete(c.byKey, k)
			}
		}
		if len(c.byKey) >= maxSecurityKeys {
			key = overflowKey(sec)
			w = c.byKey[key]
		}
	}
	if w != nil && now.Sub(w.start) < SecurityWindow {
		w.suppressed++
		w.last = sec
		return false, 0
	}
	if c.queued >= SecurityBudget {
		if w == nil {
			// counted, so the key's next event or its summary says so
			w = &capWindow{start: now}
			c.byKey[key] = w
		}
		w.suppressed++
		w.last = sec
		return false, 0
	}
	c.queued++
	if w == nil {
		c.byKey[key] = &capWindow{start: now, last: sec}
		return true, 0
	}
	suppressed = w.suppressed
	w.start, w.suppressed, w.last = now, 0, sec
	return true, suppressed
}

// due takes the summaries of the keys whose window ended with events left
// out, as many as the window's budget has room for, and forgets the keys
// whose window ended with none.
func (c *securityCap) due(now time.Time, all bool) []Security {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.windowStart) >= SecurityWindow {
		c.windowStart, c.queued = now, 0
	}
	var out []Security
	for k, w := range c.byKey {
		if !all && now.Sub(w.start) < SecurityWindow {
			continue
		}
		if w.suppressed == 0 {
			delete(c.byKey, k)
			continue
		}
		if !all && c.queued >= SecurityBudget {
			continue
		}
		c.queued++
		sum := w.last
		sum.Count, sum.WaitingS, sum.At = 0, 0, time.Time{}
		sum.suppressed = w.suppressed
		out = append(out, sum)
		delete(c.byKey, k)
	}
	return out
}

// Security is one security event before the cap.
type Security struct {
	// Type is one of the Security* types.
	Type Type
	// Address is where it came from, "" when no address is known (a new
	// device).
	Address string
	// DeviceID is the device it is about when the server knows it is that
	// device; ClaimedID a device ID the request only named.
	DeviceID  string
	ClaimedID string
	// NodeID is the relay node that refused, for a relay_refused of a
	// node; "" for the central relay.
	NodeID string
	// Reason says more in a word ("ip_blocked", "uuid_mismatch").
	Reason string
	// Count is how many times it happened (refused tokens in the window),
	// 0 when not counted.
	Count int64
	// WaitingS is how long a join request has waited, in seconds.
	WaitingS int64
	// Subject names it for people (a device's name).
	Subject string
	// Key, for a one-shot event, keeps it from being queued twice.
	Key string
	// At is when it happened; zero is now.
	At time.Time

	// suppressed is set on the summary of a key whose events were left out
	suppressed int
}

// EmitSecurity queues a security event and reports whether it went into
// the queue: false when the cap left it out (it counts in the next one) or
// it couldn't be written (the error says why). A nil service does nothing.
func (s *Service) EmitSecurity(ctx context.Context, sec Security) (bool, error) {
	if s == nil || !strings.HasPrefix(string(sec.Type), "security.") {
		return false, nil
	}
	ev, ok := s.securityEvent(sec)
	if !ok {
		return false, nil
	}
	if _, err := s.emit(ctx, ev); err != nil {
		return false, err
	}
	return true, nil
}

// securityEvent is the event of a security event that passes the cap; a
// one-shot event always passes.
func (s *Service) securityEvent(sec Security) (Event, bool) {
	suppressed := 0
	if !oneShot(sec.Type) {
		ok, n := s.secCap.note(sec, s.o.Now())
		if !ok {
			return Event{}, false
		}
		suppressed = n
	}
	return securityEventOf(sec, suppressed), true
}

// securityEventOf is the event of a security event; numbers that aren't
// known are left out.
func securityEventOf(sec Security, suppressed int) Event {
	if sec.suppressed > 0 {
		suppressed = sec.suppressed
	}
	data := map[string]any{"from_ip": sec.Address, "reason": sec.Reason, "claimed_id": sec.ClaimedID}
	if sec.Count > 0 {
		data["count"] = sec.Count
	}
	if suppressed > 0 {
		data["suppressed"] = int64(suppressed)
	}
	if sec.Type == SecurityRelayRefused {
		data["node_id"] = sec.NodeID
	}
	if sec.Type == SecurityJoinRequestWaiting && sec.WaitingS > 0 {
		data["waiting_s"] = sec.WaitingS
	}
	ev := Event{Type: sec.Type, OccurredAt: httpx.TimeOf(sec.At), Subject: sec.Subject, Link: AuditLink(), Data: data, Key: sec.Key}
	if sec.DeviceID != "" {
		ev.Device = &Device{ID: sec.DeviceID}
		ev.Link = DeviceLink(sec.DeviceID)
	}
	if ev.Subject == "" {
		ev.Subject = sec.Reason
	}
	return ev
}

// FlushSecurity queues the summaries of the keys whose window ended with
// events left out, within the budget; all sends every key's summary now,
// regardless of window and budget (the bridge's last pass before the
// instance stops).
func (s *Service) FlushSecurity(ctx context.Context, all bool) {
	if s == nil {
		return
	}
	for _, sec := range s.secCap.due(s.o.Now(), all) {
		if _, err := s.emit(ctx, securityEventOf(sec, 0)); err != nil {
			s.logError("Summary of "+string(sec.Type)+" not queued:", err)
		}
	}
}
