package kit

import (
	"context"
	"strconv"
	"sync"
	"time"
)

// TokenRefusals keeps track of device requests whose access token was
// refused (RequireDeviceToken), by address. Someone trying tokens shows
// up three ways: a log line per address and minute that says how many
// more there were, a count in the metrics, and, when an address reaches
// DeviceTokenRefusalLimit refusals within DeviceTokenRefusalWindow, one
// call of the limit function (an audit entry and a security event) per
// window.
type TokenRefusals struct {
	mu     sync.Mutex
	byAddr map[string]*tokenWindow
	now    func() time.Time
	log    *Logger
	// count is told about every refusal (the metrics); nil counts none
	count func()
	// limit is told when an address reaches the limit; nil tells nobody
	limit func(ctx context.Context, address string, refusals int)
}

// tokenWindow is what one address did in its window.
type tokenWindow struct {
	start    time.Time
	refusals int
	// logged is when its last log line was written; skipped counts the
	// refusals since without a line
	logged  time.Time
	skipped int
}

// The limit of refused device tokens: as many as the sign-in lockout's
// failed attempts, in its window.
const (
	DeviceTokenRefusalLimit  = 10
	DeviceTokenRefusalWindow = 15 * time.Minute
	// tokenLogEvery is how often one address gets a log line
	tokenLogEvery = time.Minute
	// maxTokenAddresses is how many addresses are kept apart; past it the
	// ones whose window passed are dropped, then new addresses only log
	maxTokenAddresses = 10000
)

// NewTokenRefusals returns the tracker. count and limit may be nil; a nil
// log logs nothing, a nil now is time.Now.
func NewTokenRefusals(log *Logger, now func() time.Time, count func(), limit func(ctx context.Context, address string, refusals int)) *TokenRefusals {
	if now == nil {
		now = time.Now
	}
	return &TokenRefusals{byAddr: map[string]*tokenWindow{}, now: now, log: log, count: count, limit: limit}
}

// Note counts a refused device token from address, for why ("Invalid or
// expired access token").
func (t *TokenRefusals) Note(ctx context.Context, address, why string) {
	if t == nil {
		return
	}
	if t.count != nil {
		t.count()
	}
	now := t.now()
	t.mu.Lock()
	w := t.byAddr[address]
	if w == nil || now.Sub(w.start) >= DeviceTokenRefusalWindow {
		if w == nil && len(t.byAddr) >= maxTokenAddresses {
			for a, old := range t.byAddr {
				if now.Sub(old.start) >= DeviceTokenRefusalWindow {
					delete(t.byAddr, a)
				}
			}
		}
		fresh := &tokenWindow{start: now}
		if w != nil {
			// the log lines go on by their own minute
			fresh.logged, fresh.skipped = w.logged, w.skipped
		}
		w = fresh
		if len(t.byAddr) < maxTokenAddresses {
			t.byAddr[address] = w
		}
	}
	w.refusals++
	refusals := w.refusals
	line, skipped := false, 0
	if now.Sub(w.logged) >= tokenLogEvery {
		line, skipped = true, w.skipped
		w.logged, w.skipped = now, 0
	} else {
		w.skipped++
	}
	t.mu.Unlock()
	if line && t.log != nil {
		text := "Refused a device token from " + address + ": " + why
		if skipped > 0 {
			text += " (" + strconv.Itoa(skipped) + " more since the last line)"
		}
		t.log.Warn(text)
	}
	if refusals == DeviceTokenRefusalLimit && t.limit != nil {
		t.limit(ctx, address, refusals)
	}
}
