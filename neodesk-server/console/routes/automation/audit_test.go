package automation_test

import (
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/replay"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// Changing a rule and acknowledging an alert write an audit entry, as
// creating and deleting a rule do. An acknowledgement that changes nothing
// (the alert was acknowledged already) writes none, and neither does a
// refused change.
func TestRuleChangeAndAcknowledgementAreAudited(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		seedOne(t, db)
		w := replay.NewWorld(t, db, nil)
		const audit = "SELECT action, details FROM audit_log WHERE action LIKE 'alert%' ORDER BY id"

		if got := w.Do(replay.Request{Role: "admin", Method: "PATCH", Path: "/api/automation/rules/1", Body: replay.Text(`{"severity":"loud"}`)}); got.Status != 400 {
			t.Fatalf("a refused change: %d %s", got.Status, got.Body)
		}
		if got := w.Rows(audit, nil); got != "[]" {
			t.Errorf("audit after a refused change: %s", got)
		}
		if got := w.Do(replay.Request{Role: "admin", Method: "PATCH", Path: "/api/automation/rules/1", Body: replay.Text(`{"name":"renamed","enabled":false,"cooldown_seconds":600}`)}); got.Status != 200 {
			t.Fatalf("change: %d %s", got.Status, got.Body)
		}
		want := `[{"action":"alert_rule_changed","details":"Rule #1: renamed, changed name, cooldown_seconds, enabled"}]`
		if got := w.Rows(audit, nil); got != want {
			t.Errorf("audit after the change: %s, want %s", got, want)
		}

		// The rule sheet sends every field on each save: only what changed is named
		if got := w.Do(replay.Request{Role: "admin", Method: "PATCH", Path: "/api/automation/rules/1", Body: replay.Text(`{"name":"renamed","enabled":false,"cooldown_seconds":600,"severity":"critical"}`)}); got.Status != 200 {
			t.Fatalf("second change: %d %s", got.Status, got.Body)
		}
		if got := w.Do(replay.Request{Role: "admin", Method: "PATCH", Path: "/api/automation/rules/1", Body: replay.Text(`{"name":"renamed","enabled":false}`)}); got.Status != 200 {
			t.Fatalf("a save without a change: %d %s", got.Status, got.Body)
		}
		want = `[{"action":"alert_rule_changed","details":"Rule #1: renamed, changed name, cooldown_seconds, enabled"},` +
			`{"action":"alert_rule_changed","details":"Rule #1: renamed, changed severity"}]`
		if got := w.Rows(audit, nil); got != want {
			t.Errorf("audit after saving again: %s, want %s", got, want)
		}

		for i := 0; i < 2; i++ {
			if got := w.Do(replay.Request{Role: "admin", Method: "POST", Path: "/api/automation/alerts/1/ack", Body: replay.Text(`{}`)}); got.Status != 200 {
				t.Fatalf("acknowledge: %d %s", got.Status, got.Body)
			}
		}
		want = `[{"action":"alert_rule_changed","details":"Rule #1: renamed, changed name, cooldown_seconds, enabled"},` +
			`{"action":"alert_rule_changed","details":"Rule #1: renamed, changed severity"},` +
			`{"action":"alert_acknowledged","details":"Alert #1 of rule renamed, device D1"}]`
		if got := w.Rows(audit, nil); got != want {
			t.Errorf("audit after acknowledging twice: %s, want %s", got, want)
		}
	})
}
