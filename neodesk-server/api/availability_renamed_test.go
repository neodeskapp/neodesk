package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestPeerAvailabilityRefusesTheOldOffsetName: the server refuses a day's
// availability asked with tz_offset with a message that names
// tz_offset_minutes.
func TestPeerAvailabilityRefusesTheOldOffsetName(t *testing.T) {
	srv, _ := newInternalServer(t, nil)
	status, body := asConsole(t, srv, http.MethodGet, "/api/peers/PEERAAA1/availability?day=2026-01-01&tz_offset=-60", "")
	if status != http.StatusBadRequest || !strings.Contains(body, "tz_offset_minutes") {
		t.Errorf("availability with tz_offset: %d %s, want 400 naming tz_offset_minutes", status, body)
	}
}
