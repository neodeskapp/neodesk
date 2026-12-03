package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestTokenAndPairingLifetimesNameTheirUnit: a device token's lifetime is
// expires_in_seconds in the body, and the old expires_in is refused with
// a message that names it, instead of making a token that never expires;
// a new pairing code says its lifetime as expires_in_seconds.
func TestTokenAndPairingLifetimesNameTheirUnit(t *testing.T) {
	srv, _ := newInternalServer(t, nil)
	status, body := asConsole(t, srv, http.MethodPost, "/api/tokens", `{"name":"one","max_uses":1,"expires_in_seconds":3600}`)
	var made struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &made); status != http.StatusCreated || err != nil {
		t.Fatalf("create: %d %s", status, body)
	}
	if left := time.Until(made.ExpiresAt); left < 59*time.Minute || left > 61*time.Minute {
		t.Errorf("a token of 3600 seconds expires at %s, %s from now", made.ExpiresAt, left)
	}
	for _, c := range []struct{ path, body string }{
		{"/api/tokens", `{"name":"old","max_uses":1,"expires_in":3600}`},
		{"/api/tokens/generate-bulk", `{"count":2,"expires_in":600}`},
	} {
		if status, body := asConsole(t, srv, http.MethodPost, c.path, c.body); status != http.StatusBadRequest || !strings.Contains(body, "expires_in_seconds") {
			t.Errorf("%s with expires_in: %d %s, want 400 naming expires_in_seconds", c.path, status, body)
		}
	}
	status, body = asConsole(t, srv, http.MethodPost, "/api/pairing/codes", `{"label":"lab"}`)
	if status != http.StatusCreated || !strings.Contains(body, `"expires_in_seconds":`) || strings.Contains(body, `"expires_in":`) {
		t.Errorf("a new pairing code: %d %s, want expires_in_seconds", status, body)
	}
}
