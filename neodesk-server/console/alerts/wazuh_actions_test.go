package alerts

import (
	"strconv"
	"strings"
	"testing"
)

// A rule's response actions go out once per raised alert, on the device
// its row names when they are taken, as the account that saved them;
// an alert without a device, or whose device was unlinked meanwhile, takes
// none, and an alert held back by the cooldown takes none either.
func TestWazuhRuleActionsGoOutWithTheAlert(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 10, Actions: []RuleAction{{Action: "isolate", UntilHours: 6}, {Action: "end_sessions", DryRun: true}},
			ActionsBy: "alice"}, nil)
		a := wazuhAlert("1.1", "100000001", 12)
		if n := w.raise(a); n != 1 {
			t.Fatalf("raised %d", n)
		}
		if len(w.responses) != 2 {
			t.Fatalf("responses %+v", w.responses)
		}
		iso, end := w.responses[0], w.responses[1]
		if iso.Action != "isolate" || iso.UntilHours != 6 || iso.DryRun || iso.Account != "alice" || iso.DeviceID != "100000001" ||
			iso.RuleID != strconv.FormatInt(id, 10) || !strings.Contains(iso.Alert, "Wazuh rule 5763, level 12") {
			t.Fatalf("isolate %+v", iso)
		}
		if end.Action != "end_sessions" || !end.DryRun {
			t.Fatalf("end sessions %+v", end)
		}
		// Raised again: the alert is the same, nothing goes out
		w.raise(a)
		if len(w.responses) != 2 {
			t.Fatalf("raised twice: %d responses", len(w.responses))
		}
		// An alert of an agent without a device takes none
		w.rule(WazuhRule{MinLevel: 10, Unlinked: true, Actions: []RuleAction{{Action: "lock_screen"}}, ActionsBy: "alice"}, nil)
		if n := w.raise(wazuhAlert("1.2", "", 12)); n != 1 {
			t.Fatalf("the unlinked agent's alert raised %d", n)
		}
		if len(w.responses) != 2 {
			t.Fatalf("an alert without a device took %+v", w.responses[2:])
		}
		// A device unlinked before the action is taken: none
		before := len(w.responses)
		a3 := wazuhAlert("1.3", "100000003", 12)
		a3.RowID = 99
		w.mu.Lock()
		w.devices[99] = ""
		w.mu.Unlock()
		w.raise(a3)
		if len(w.responses) != before {
			t.Fatalf("an unlinked device got %+v", w.responses[before:])
		}
	})
}

// The stored actions survive a read, and an empty list drops the account.
func TestWazuhRuleActionsAreStored(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 7, BrakePerHour: 60, Actions: []RuleAction{{Action: "lock_screen"}}, ActionsBy: "alice"}, nil)
		rules, err := WazuhRules(t.Context(), w.db)
		if err != nil {
			t.Fatal(err)
		}
		r := rules[strconv.FormatInt(id, 10)]
		if r == nil || len(r.Actions) != 1 || r.Actions[0].Action != "lock_screen" || r.ActionsBy != "alice" {
			t.Fatalf("read back %+v", r)
		}
		if err := SetWazuhRule(t.Context(), w.db, id, WazuhRule{MinLevel: 7, BrakePerHour: 60, ActionsBy: "alice"}); err != nil {
			t.Fatal(err)
		}
		rules, _ = WazuhRules(t.Context(), w.db)
		if r := rules[strconv.FormatInt(id, 10)]; len(r.Actions) != 0 || r.ActionsBy != "" {
			t.Fatalf("after clearing %+v", r)
		}
	})
}
