package integrations

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

// Security events (security.*) say what the server refused or noticed:
// an address on the blocklist, a banned device trying to register, a
// device's key that doesn't match, a rate limit, a relay leg the relay
// refused, a new device, a waiting join request, a sign-in lockout and
// device tokens refused again and again. They come from outside, so one
// address can raise them as fast as it can send: each kind is queued
// once per address in SecurityWindow, and the next one queued for that
// address and kind says in "suppressed" how many were left out. Over
// every address together at most SecurityBudget a window are queued, so
// many forged addresses can't fill the queue either.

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
	// SecurityJoinRequestWaiting: a device waits under Join requests.
	SecurityJoinRequestWaiting Type = "security.join_request_waiting"
	// SecuritySignInLockout: an account name or an address reached the
	// limit of failed sign-ins.
	SecuritySignInLockout Type = "security.signin_lockout"
	// SecurityDeviceTokenRefused: an address had device tokens refused
	// again and again.
	SecurityDeviceTokenRefused Type = "security.device_token_refused"
)

// securityKinds are the kinds the signal and relay servers publish on
// the bus (events.EventSecurity).
var securityKinds = map[string]Type{
	"address_blocked": SecurityAddressBlocked, "banned_device": SecurityBannedDevice,
	"key_mismatch": SecurityKeyMismatch, "rate_limited": SecurityRateLimited, "relay_refused": SecurityRelayRefused,
}

// The cap of the security events.
const (
	SecurityWindow = time.Minute
	SecurityBudget = 600
	// maxSecurityKeys is how many address and kind pairs the cap keeps
	// apart; past it, the ones whose window passed are dropped first.
	maxSecurityKeys = 20000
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
}

// note counts an event of kind from address and reports whether to queue
// it, with how many of the pair were left out since the last one queued.
func (c *securityCap) note(kind, address string, now time.Time) (ok bool, suppressed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey == nil {
		c.byKey = map[string]*capWindow{}
	}
	if now.Sub(c.windowStart) >= SecurityWindow {
		c.windowStart, c.queued = now, 0
	}
	key := kind + "|" + address
	w := c.byKey[key]
	if w != nil && now.Sub(w.start) < SecurityWindow {
		w.suppressed++
		return false, 0
	}
	if c.queued >= SecurityBudget {
		if w != nil {
			w.suppressed++
		} else if len(c.byKey) < maxSecurityKeys {
			// counted, so the next one that goes out says so
			c.byKey[key] = &capWindow{start: time.Time{}, suppressed: 1}
		}
		return false, 0
	}
	c.queued++
	if w == nil {
		if len(c.byKey) >= maxSecurityKeys {
			for k, old := range c.byKey {
				if now.Sub(old.start) >= SecurityWindow {
					delete(c.byKey, k)
				}
			}
		}
		if len(c.byKey) < maxSecurityKeys {
			c.byKey[key] = &capWindow{start: now}
		}
		return true, 0
	}
	suppressed = w.suppressed
	w.start, w.suppressed = now, 0
	return true, suppressed
}

// Security is one security event before the cap.
type Security struct {
	// Type is one of the Security* types.
	Type Type
	// Address is where it came from, "" when no address is known (a new
	// device, a lockout of an account name).
	Address string
	// DeviceID is the device it is about, "" for none.
	DeviceID string
	// Reason says more in a word ("ip_blocked", "uuid_mismatch").
	Reason string
	// Account is an account name it is about (a lockout), "" for none.
	Account string
	// Count is how many times it happened (failed sign-ins, refused
	// tokens), 0 when not counted.
	Count int64
	// Subject names it for people (a device's name).
	Subject string
	// At is when it happened; zero is now.
	At time.Time
}

// EmitSecurity queues a security event within the cap and reports
// whether it was queued. A nil service does nothing.
func (s *Service) EmitSecurity(ctx context.Context, sec Security) bool {
	if s == nil || !strings.HasPrefix(string(sec.Type), "security.") {
		return false
	}
	ev, ok := s.securityEvent(sec)
	if !ok {
		return false
	}
	s.Emit(ctx, ev)
	return true
}

// securityEvent is the event of a security event that passes the cap.
func (s *Service) securityEvent(sec Security) (Event, bool) {
	scope := sec.Address
	if scope == "" {
		scope = "device:" + sec.DeviceID + "|account:" + strings.ToLower(sec.Account)
	}
	ok, suppressed := s.secCap.note(string(sec.Type), scope, s.o.Now())
	if !ok {
		return Event{}, false
	}
	ev := Event{Type: sec.Type, OccurredAt: httpx.TimeOf(sec.At), Subject: sec.Subject, Link: AuditLink(),
		Data: map[string]any{"from_ip": sec.Address, "reason": sec.Reason, "account": sec.Account,
			"count": sec.Count, "suppressed": int64(suppressed)}}
	if sec.DeviceID != "" {
		ev.Device = &Device{ID: sec.DeviceID}
		ev.Link = DeviceLink(sec.DeviceID)
	}
	if ev.Subject == "" {
		ev.Subject = sec.Reason
	}
	return ev, true
}
