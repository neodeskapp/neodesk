package automation_test

import (
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/replay"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// A rule paused for a while shows who paused it until when in the rules
// list; resuming ends the pause. A rule muted for one device counts the
// device. Each step writes its audit entry.
func TestPauseResumeAndMute(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		w := newWorld(t, db)
		w.Exec("INSERT INTO alert_rules (id, name, condition_type) VALUES (7, 'CPU', 'cpu_usage')", nil)
		do := func(method, path, body string) replay.Answer {
			req := replay.Request{Role: "admin", Method: method, Path: path}
			if body != "" {
				req.Body = replay.Text(body)
			}
			return w.Do(req)
		}
		if got := do("POST", "/api/automation/rules/7/pause", `{"minutes":60}`); got.Status != 200 {
			t.Fatalf("pause: %d %s", got.Status, got.Body)
		}
		if got := do("GET", "/api/automation/rules", ""); !strings.Contains(got.Body, `"pause_ends_at":"`) || !strings.Contains(got.Body, `"paused_by":"e2e_admin"`) {
			t.Errorf("rules after the pause: %s", got.Body)
		}
		if got := do("POST", "/api/automation/rules/7/pause", `{"minutes":0}`); got.Status != 400 {
			t.Errorf("a pause that ends now: %d %s", got.Status, got.Body)
		}
		if got := do("POST", "/api/automation/rules/8/pause", `{"minutes":60}`); got.Status != 404 {
			t.Errorf("no such rule: %d %s", got.Status, got.Body)
		}
		if got := do("DELETE", "/api/automation/rules/7/pause", ""); got.Status != 200 {
			t.Fatalf("resume: %d %s", got.Status, got.Body)
		}
		if got := do("DELETE", "/api/automation/rules/7/pause", ""); got.Status != 409 {
			t.Errorf("resume again: %d %s", got.Status, got.Body)
		}
		if got := do("GET", "/api/automation/rules", ""); strings.Contains(got.Body, `pause_ends_at`) {
			t.Errorf("rules after the resume: %s", got.Body)
		}
		// A device the server doesn't know is no device to mute (#635)
		if got := do("POST", "/api/automation/rules/7/mute", `{"device_id":"999999999","minutes":240}`); got.Status != 400 || !strings.Contains(got.Body, "Unknown device") {
			t.Errorf("mute an unknown device: %d %s", got.Status, got.Body)
		}
		if got := do("POST", "/api/automation/rules/7/mute", `{"device_id":"D1","minutes":240}`); got.Status != 200 {
			t.Fatalf("mute: %d %s", got.Status, got.Body)
		}
		if got := do("GET", "/api/automation/rules", ""); !strings.Contains(got.Body, `"muted_devices":1`) {
			t.Errorf("rules after the mute: %s", got.Body)
		}
		if got := do("GET", "/api/automation/snoozes", ""); !strings.Contains(got.Body, `"device_id":"D1"`) || !strings.Contains(got.Body, `"rule_name":"CPU"`) {
			t.Errorf("snoozes: %s", got.Body)
		}
		if got := do("DELETE", "/api/automation/rules/7/mute?device_id=D1", ""); got.Status != 200 {
			t.Fatalf("unmute: %d %s", got.Status, got.Body)
		}
		actions := w.Rows("SELECT action FROM audit_log WHERE action LIKE 'alert_rule_%' ORDER BY id", nil)
		want := `[{"action":"alert_rule_paused"},{"action":"alert_rule_resumed"},{"action":"alert_rule_muted_for_device"},{"action":"alert_rule_unmuted_for_device"}]`
		if actions != want {
			t.Errorf("audit %s, want %s", actions, want)
		}
	})
}
