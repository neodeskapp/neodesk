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

// The endpoint rules of the device audit file (117908 to 117917) raise
// NeoDesk alerts since #990, so a rule's actions may answer them, and an
// action may cause the next such alert on the device (a lock the audit
// file reports, say). The loop stays bounded: a device's alerts within
// the rule's cooldown take one round of actions, and the rule's brake
// stops it across devices; the API server's caps hold behind both.
func TestEndpointRuleAlertsTakeBoundedActions(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		w.rule(WazuhRule{MinLevel: 3, RuleIDs: []string{"117910"}, BrakePerHour: 3, Actions: []RuleAction{{Action: "lock_screen"}},
			ActionsBy: "alice"}, nil)
		endpoint := func(id, device string) WazuhAlert {
			a := wazuhAlert(id, device, 12, "neodesk", "neodesk_endpoint")
			a.RuleID = "117910"
			return a
		}
		for i := 0; i < 5; i++ {
			w.raise(endpoint("9."+strconv.Itoa(i), "100000001"))
		}
		if len(w.responses) != 1 {
			t.Fatalf("one device's alerts within the cooldown took %d actions, want 1", len(w.responses))
		}
		for i := 2; i <= 9; i++ {
			w.raise(endpoint("9.1"+strconv.Itoa(i), "10000000"+strconv.Itoa(i)))
		}
		// The brake pauses the rule once it raised more than 3 in the hour
		if len(w.responses) != 4 {
			t.Fatalf("alerts of many devices took %d actions, want 4, then the brake", len(w.responses))
		}
	})
}

// A rule that names an organization's connection hands its actions over
// with that organization, read when the action is taken, so the server
// acts only on its devices (W102); a rule on every connection names none,
// and a rule whose connection is gone takes none.
func TestWazuhRuleActionsCarryTheirConnectionsOrganization(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		w.mu.Lock()
		w.connOrgs["wzc_1"] = "acme"
		w.mu.Unlock()
		w.rule(WazuhRule{MinLevel: 10, ConnectionID: "wzc_1", Actions: []RuleAction{{Action: "lock_screen"}}, ActionsBy: "alice"}, nil)
		w.raise(wazuhAlert("2.1", "100000001", 12))
		if len(w.responses) != 1 || w.responses[0].OrgID != "acme" || w.responses[0].RuleConnection != "wzc_1" {
			t.Fatalf("the rule of Acme's connection: %+v", w.responses)
		}
		// The connection moved to the server meanwhile (a test world only):
		// the organization is read when the action is taken
		w.mu.Lock()
		w.connOrgs["wzc_1"] = ""
		w.mu.Unlock()
		w.raise(wazuhAlert("2.2", "100000002", 12))
		if len(w.responses) != 2 || w.responses[1].OrgID != "" {
			t.Fatalf("the organization read again: %+v", w.responses)
		}
		// The connection is gone: nothing goes out
		w.mu.Lock()
		delete(w.connOrgs, "wzc_1")
		w.mu.Unlock()
		w.raise(wazuhAlert("2.3", "100000003", 12))
		if len(w.responses) != 2 {
			t.Fatalf("a gone connection's rule acted: %+v", w.responses[2:])
		}
	})
}
