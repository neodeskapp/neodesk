package catalogue

import "testing"

// Every row says whether it is server-wide, and the rows an organization
// receives by name are rows of the catalogue.
func TestEveryRowSaysWhetherItIsServerWide(t *testing.T) {
	for _, r := range Rows() {
		if _, known := r.ServerWide(); !known {
			t.Errorf("%s %s (category %q) doesn't say whether it is server-wide", r.Kind, r.Key, r.Category)
		}
	}
	for key := range organizationRows {
		if _, ok := Lookup(AuditAction, key); !ok {
			t.Errorf("%s is no audit action of the catalogue", key)
		}
	}
	for key, want := range map[string]bool{"user_updated": true, "wazuh_connection_changed": false, "device_response_requested": false} {
		if got := ServerWideOf(AuditAction, key); got != want {
			t.Errorf("%s server-wide: %v, want %v", key, got, want)
		}
	}
	if !ServerWideOf(AuditAction, "no_such_action") {
		t.Error("an action the catalogue doesn't know goes to an organization")
	}
}
