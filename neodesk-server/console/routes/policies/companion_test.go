package policies

import (
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/api"
)

// TestCompanionAppliesNamesRealSettings: every setting the console says the
// receiver app applies is a setting of that group, so a renamed setting
// can't leave the console naming one that no longer exists.
func TestCompanionAppliesNamesRealSettings(t *testing.T) {
	fields := map[string]map[string]bool{}
	for _, group := range api.PolicyFields() {
		fields[group.Group] = map[string]bool{}
		for _, name := range group.Fields {
			fields[group.Group][name] = true
		}
	}
	for group, names := range companionApplies {
		if serverGroups[group] {
			t.Errorf("%s is applied by the server, not by the receiver app", group)
		}
		for _, name := range names {
			if !fields[group][name] {
				t.Errorf("companionApplies names %s.%s, which is no policy setting", group, name)
			}
		}
	}
}

// TestCompanionAppliesTheAllowedOperators: the receiver app and the
// server's caller check apply the organization's allowed operators to
// unattended callers (A279), so the policy page says so.
func TestCompanionAppliesTheAllowedOperators(t *testing.T) {
	found := false
	for _, name := range companionApplies["security"] {
		found = found || name == "allowed_operators"
	}
	if !found {
		t.Fatalf("companionApplies security %v, want allowed_operators among them", companionApplies["security"])
	}
}
