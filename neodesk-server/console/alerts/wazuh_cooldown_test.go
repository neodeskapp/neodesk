package alerts

import (
	"context"
	"testing"
)

// On the first real server a failed login's alert (5710, level 5) raised
// a NeoDesk alert, and the brute-force alert seconds later (5712, level
// 10) raised nothing: the rule's cooldown counted per device only. It
// counts per rule, device (or agent) and Wazuh rule (W81), and a held
// alert says which rule held it and how long after its last alert.
func TestWazuhCooldownCountsPerWazuhRule(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 5, Unlinked: true}, nil)
		login := func(alertID, device, rule string, level int) WazuhAlert {
			a := wazuhAlert(alertID, device, level)
			a.RuleID = rule
			return a
		}
		if n := w.raise(login("1.1", "100000001", "5710", 5)); n != 1 {
			t.Fatalf("the first alert raised %d", n)
		}
		if n := w.raise(login("1.2", "100000001", "5712", 10)); n != 1 {
			t.Fatalf("the brute-force alert after the login alert raised %d, want 1", n)
		}
		if n := w.raise(login("1.3", "", "5710", 5), login("1.4", "", "5712", 10)); n != 2 {
			t.Fatalf("two Wazuh rules on an agent without a device raised %d, want 2", n)
		}
		again := login("1.5", "100000001", "5710", 5)
		again.RowID = 99
		n, held, err := w.engine.RaiseWazuhHeld(context.Background(), []WazuhAlert{again})
		if err != nil || n != 0 {
			t.Fatalf("the same Wazuh rule within the cooldown raised %d (%v)", n, err)
		}
		h, ok := held[99]
		if !ok || h.RuleName == "" || h.AfterMS < 0 || h.AfterMS > 60_000 {
			t.Fatalf("held back: %+v %v, want the rule's name and the time since its alert", held, ok)
		}
		_ = id
	})
}
