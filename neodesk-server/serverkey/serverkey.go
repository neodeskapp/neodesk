// Package serverkey is the server key check of punch-hole and relay
// requests. RustDesk clients send the server's public key (the "Key" of
// their network settings) as licence_key in PunchHoleRequest and in the
// RequestRelay they send the relay; hbbs answers a punch-hole request
// with another key LICENSE_MISMATCH and hbbr closes such a relay
// connection. NeoDesk does the same while the check is on. While it is
// off, requests without the key are accepted and the devices that sent
// them are counted, so the console can say whether turning it on would
// cut off a device.
package serverkey

import (
	"strings"
	"sync"
	"time"
)

// Window is how far back Recent counts.
const Window = 7 * 24 * time.Hour

// maxDevices bounds the devices remembered; past it the oldest go.
const maxDevices = 4096

// Check compares licence keys with the server's public key.
type Check struct {
	key     string
	enforce func() bool
	now     func() time.Time
	started time.Time

	mu   sync.Mutex
	seen map[string]time.Time // device -> last request without the key
}

// New is the check for the server key key (base64, as clients have it);
// enforce reports at each request whether the check is on.
func New(key string, enforce func() bool) *Check {
	return newCheck(key, enforce, time.Now)
}

func newCheck(key string, enforce func() bool, now func() time.Time) *Check {
	return &Check{key: strings.TrimSpace(key), enforce: enforce, now: now, started: now(), seen: map[string]time.Time{}}
}

// Matches reports whether licenceKey is the server's key. Without a
// server key every key matches.
func (c *Check) Matches(licenceKey string) bool {
	return c == nil || c.key == "" || strings.TrimSpace(licenceKey) == c.key
}

// Enforced reports whether the check is on.
func (c *Check) Enforced() bool {
	return c != nil && c.enforce != nil && c.enforce()
}

// Refuse reports whether a request with licenceKey is refused: the key
// is not the server's and the check is on.
func (c *Check) Refuse(licenceKey string) bool {
	return !c.Matches(licenceKey) && c.Enforced()
}

// Note records that device sent a request without the server's key
// that was accepted.
func (c *Check) Note(device string) {
	if c == nil || device == "" {
		return
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[device]; !ok && len(c.seen) >= maxDevices {
		c.pruneLocked(now)
		if len(c.seen) >= maxDevices {
			oldest, at := "", now
			for d, t := range c.seen {
				if t.Before(at) {
					oldest, at = d, t
				}
			}
			delete(c.seen, oldest)
		}
	}
	c.seen[device] = now
}

// Recent returns how many devices sent a request without the key in
// the last Window, and when that count starts: Window ago, or the start
// of the server when that is later.
func (c *Check) Recent() (int, time.Time) {
	if c == nil {
		return 0, time.Time{}
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	since := now.Add(-Window)
	if c.started.After(since) {
		since = c.started
	}
	return len(c.seen), since
}

func (c *Check) pruneLocked(now time.Time) {
	for d, t := range c.seen {
		if now.Sub(t) > Window {
			delete(c.seen, d)
		}
	}
}
