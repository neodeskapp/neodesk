package cdap

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

// TestRegisterRefusesTheOldHeartbeatName: an agent whose manifest still
// sends heartbeat_interval is refused at registration with an error that
// names heartbeat_interval_seconds, instead of getting the default interval
// and a heartbeat timeout a minute later; the gateway logs it once per
// agent, not on every reconnect.
func TestRegisterRefusesTheOldHeartbeatName(t *testing.T) {
	w := newCDAPWorld(t)
	createAPIKey(t, w.db, "apikey-mine-0123456789abcdef", "mine", "global_admin", "")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for range 2 {
		c := w.dial(t)
		if m := c.authWith("apikey-mine-0123456789abcdef", "plc-old"); m.Type != "auth_result" {
			t.Fatalf("auth %s %s", m.Type, m.Payload)
		}
		c.send("register", map[string]any{"manifest": map[string]any{
			"device":             map[string]any{"name": "Old agent", "type": "iot"},
			"heartbeat_interval": 120,
		}})
		if m := c.read(); m.Type != "error" || !strings.Contains(string(m.Payload), "heartbeat_interval_seconds") {
			t.Errorf("register answered %s %s, want an error naming heartbeat_interval_seconds", m.Type, m.Payload)
		}
		c.conn.Close(websocket.StatusNormalClosure, "")
		w.settle(t, 0)
	}
	if n := strings.Count(logged.String(), "plc-old: manifest refused"); n != 1 {
		t.Errorf("the refusal was logged %d times, want once:\n%s", n, logged.String())
	}
}

// TestQualityReportWithOldNamesIsLoggedOnce: a browser tab from before the
// formats standard sends bandwidth_kb and frame_loss; the gateway logs it
// once per session with the new names and changes nothing.
func TestQualityReportWithOldNamesIsLoggedOnce(t *testing.T) {
	w := newCDAPWorld(t)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for range 2 {
		w.g.HandleQualityReport(context.Background(), "s-old", []byte(`{"session_id":"s-old","bandwidth_kb":50,"frame_loss":0.3}`))
	}
	if n := strings.Count(logged.String(), "s-old: quality report refused: bandwidth_kb is now named bandwidth_bps"); n != 1 {
		t.Errorf("the refusal was logged %d times, want once:\n%s", n, logged.String())
	}
}
