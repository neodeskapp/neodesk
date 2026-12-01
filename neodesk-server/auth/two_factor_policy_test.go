package auth

import (
	"reflect"
	"testing"
)

// TestParseTwoFactorPolicy: the stored rule keeps known roles, custom
// roles (also before this process loaded them), organization ids and
// known providers, each once; text that is no rule is the empty rule,
// whose lists are not nil.
func TestParseTwoFactorPolicy(t *testing.T) {
	got := ParseTwoFactorPolicy(`{"roles":["operator"," operator","pro","custom_auditors","nobody"],"organizations":["org-a","","org-a"],"trusted_providers":["saml","local","kerberos","saml"]}`)
	want := TwoFactorPolicy{Roles: []string{"operator", "custom_auditors"}, Organizations: []string{"org-a"}, TrustedProviders: []string{"saml"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parsed %+v, want %+v", got, want)
	}
	for _, text := range []string{"", "null", "[]", "not json"} {
		p := ParseTwoFactorPolicy(text)
		if !p.Empty() || p.Roles == nil || p.Organizations == nil || p.TrustedProviders == nil {
			t.Errorf("%q: %+v", text, p)
		}
	}
}

// TestTwoFactorRoleChoice: the console's roles and the custom roles that
// exist may be named; Pro accounts, the old admin and unknown custom
// roles may not.
func TestTwoFactorRoleChoice(t *testing.T) {
	SetCustomRoles([]CustomRole{{Name: "custom_auditors", Label: "Auditors"}})
	t.Cleanup(func() { SetCustomRoles(nil) })
	for role, want := range map[string]bool{
		RoleSuperAdmin: true, RoleServerAdmin: true, RoleGlobalAdmin: true, RoleOperator: true,
		RoleViewer: true, RoleGuestIssuer: true, "custom_auditors": true,
		"custom_ghosts": false, RolePro: false, "": false, "root": false,
	} {
		if got := TwoFactorRoleChoice(role); got != want {
			t.Errorf("%q: %v", role, got)
		}
	}
}

// TestTwoFactorPolicyRequires: the rule covers its roles (the old admin as
// super admin) and its organizations' members, whichever way they sign
// in, unless the admin trusts the identity provider; a local password is
// never trusted, and an account made by SCIM counts as trusted only where
// OIDC and SAML both are.
func TestTwoFactorPolicyRequires(t *testing.T) {
	p := TwoFactorPolicy{Roles: []string{RoleOperator, RoleSuperAdmin}, Organizations: []string{"org-a"}, TrustedProviders: []string{SignInSAML, SignInLDAP}}
	cases := []struct {
		role   string
		orgs   []string
		method string
		want   bool
	}{
		{RoleOperator, nil, SignInLocal, true},
		{RoleOperator, nil, SignInOIDC, true},
		{RoleOperator, nil, SignInSAML, false},
		{RoleOperator, nil, SignInLDAP, false},
		{RoleAdmin, nil, SignInLocal, true},
		{RoleViewer, nil, SignInLocal, false},
		{RoleViewer, []string{"org-b", "org-a"}, SignInOIDC, true},
		{RoleViewer, []string{"org-b"}, SignInOIDC, false},
	}
	for _, c := range cases {
		if got := p.RequiresOf(c.role, c.orgs, c.method); got != c.want {
			t.Errorf("RequiresOf(%s, %v, %s) = %v", c.role, c.orgs, c.method, got)
		}
	}
	if p.Trusts(SignInLocal) || p.Trusts("") {
		t.Error("a local password is trusted")
	}
	if !p.RequiresOfProvider(RoleOperator, nil, "scim") {
		t.Error("a SCIM account counts as trusted with OIDC untrusted")
	}
	p.TrustedProviders = append(p.TrustedProviders, SignInOIDC)
	if p.RequiresOfProvider(RoleOperator, nil, "scim") {
		t.Error("a SCIM account is required with OIDC and SAML trusted")
	}
	if !p.RequiresOfProvider(RoleOperator, nil, "") {
		t.Error("a local account is left out")
	}
}
