package limits

import (
	"net/http"
	"testing"
	"time"
)

// The desktop app asks GET /api/oidc/auth-query every second until the
// person allows a browser sign-in, next to its heartbeat and its other
// calls. Within the 60 requests a minute of everything else the sign-in
// ended with 429 "Too many requests" after about a minute. The poll counts
// against a limiter of its own, and the other calls keep their 60.
func TestClientAPISignInPollHasItsOwnLimit(t *testing.T) {
	now := time.UnixMilli(1_750_000_000_000)
	h := wanHandler(WANOptions{Now: func() time.Time { return now }}, nil)
	poll := func() int {
		return hit(h, wanRequest("GET", "/api/oidc/auth-query?code=c&id=1&uuid=2", -1)).Code
	}
	other := func() int { return hit(h, wanRequest("GET", "/api/branding", -1)).Code }

	// Two minutes of a sign-in that waits for the person in the browser,
	// with the app's other calls in between, all in one window.
	for i := 1; i <= 120; i++ {
		if code := poll(); code != http.StatusOK {
			t.Fatalf("poll %d: %d, want 200", i, code)
		}
		if i%3 == 0 {
			if code := other(); code != http.StatusOK {
				t.Fatalf("other call next to poll %d: %d, want 200", i, code)
			}
		}
	}
	// The other calls still have their own budget of 60, 40 of it used.
	for i := 41; i <= 60; i++ {
		if code := other(); code != http.StatusOK {
			t.Fatalf("other call %d: %d, want 200", i, code)
		}
	}
	if code := other(); code != http.StatusTooManyRequests {
		t.Errorf("other call 61: %d, want 429", code)
	}
	// The poll has a limit too.
	for i := 121; i <= 180; i++ {
		if code := poll(); code != http.StatusOK {
			t.Fatalf("poll %d: %d, want 200", i, code)
		}
	}
	rec := hit(h, wanRequest("GET", "/api/oidc/auth-query?code=c", -1))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("RateLimit-Limit") != "180" {
		t.Errorf("poll 181: %d limit %q, want 429 and 180", rec.Code, rec.Header().Get("RateLimit-Limit"))
	}
	// The next window starts afresh.
	now = now.Add(61 * time.Second)
	if code := poll(); code != http.StatusOK {
		t.Errorf("poll in the next window: %d, want 200", code)
	}
}
