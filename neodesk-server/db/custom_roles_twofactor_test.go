package db

import (
	"reflect"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
)

// TestCustomRoleNamedByTwoFactorRule: a custom role that the rule of
// two-factor sign-in by role names is in use, so it is not deleted while
// the rule would then name a role that no longer exists.
func TestCustomRoleNamedByTwoFactorRule(t *testing.T) {
	d := newTestDB(t)
	uses, err := d.CustomRoleUses("custom_auditors")
	if err != nil || uses.InUse() {
		t.Fatalf("before the rule: %+v %v", uses, err)
	}
	if err := d.SetConfig(auth.TwoFactorPolicyKey, `{"roles":["operator","custom_auditors"],"organizations":[],"trusted_providers":[]}`); err != nil {
		t.Fatal(err)
	}
	uses, err = d.CustomRoleUses("custom_auditors")
	if err != nil || !reflect.DeepEqual(uses.Settings, []string{auth.TwoFactorPolicyKey}) {
		t.Errorf("with the rule: %+v %v", uses, err)
	}
	if uses, _ := d.CustomRoleUses("custom_other"); uses.InUse() {
		t.Errorf("a role the rule does not name: %+v", uses)
	}
}
