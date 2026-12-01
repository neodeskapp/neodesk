package auth

import (
	"encoding/json"
	"strings"
)

// TwoFactorPolicyKey is the server_config key of the rule that requires
// two-factor sign-in by role and by organization (Settings, Sign-in, in
// the web console; PUT /api/settings/two-factor). Its value is the JSON of
// a TwoFactorPolicy. Unlike the older switch require_two_factor, which
// covers local accounts only, it covers directory (LDAP) and single
// sign-on (OIDC, SAML) accounts too: they meet it with a second factor of
// NeoDesk (the authenticator app or a passkey), unless the admin trusts
// their identity provider to ask for one itself (TrustedProviders).
const TwoFactorPolicyKey = "two_factor_policy"

// The ways an account signs in, as TwoFactorPolicy names them.
const (
	SignInLocal = "local"
	SignInLDAP  = "ldap"
	SignInOIDC  = "oidc"
	SignInSAML  = "saml"
)

// TwoFactorProviders are the identity providers an admin can trust to ask
// for a second factor themselves, in the order the settings list them. A
// local password is never trusted.
var TwoFactorProviders = []string{SignInOIDC, SignInSAML, SignInLDAP}

// TwoFactorPolicy says whose sign-in must use a second factor.
type TwoFactorPolicy struct {
	// Roles are the roles whose accounts must use one: built-in roles
	// that sign in to the console, and custom roles.
	Roles []string `json:"roles"`
	// Organizations are the ids of the organizations whose members must
	// use one.
	Organizations []string `json:"organizations"`
	// TrustedProviders are the identity providers whose sign-ins meet the
	// rule without a factor of NeoDesk: "oidc", "saml", "ldap".
	TrustedProviders []string `json:"trusted_providers"`
}

// TwoFactorRoleChoice reports whether a role may be named in the rule:
// the roles that sign in to the console, the custom roles included. The
// old role "admin" is named as super_admin.
func TwoFactorRoleChoice(role string) bool {
	switch role {
	case RoleSuperAdmin, RoleServerAdmin, RoleGlobalAdmin, RoleOperator, RoleViewer, RoleGuestIssuer:
		return true
	}
	return IsCustomRole(role)
}

// TwoFactorProviderChoice reports whether a provider may be trusted.
func TwoFactorProviderChoice(provider string) bool {
	for _, p := range TwoFactorProviders {
		if p == provider {
			return true
		}
	}
	return false
}

// ParseTwoFactorPolicy reads the stored rule. Text that is no JSON object
// is no rule; names that are not roles or known providers, empty
// organization ids and repeats are left out.
func ParseTwoFactorPolicy(value string) TwoFactorPolicy {
	var raw TwoFactorPolicy
	if json.Unmarshal([]byte(value), &raw) != nil {
		return TwoFactorPolicy{Roles: []string{}, Organizations: []string{}, TrustedProviders: []string{}}
	}
	return raw.Clean()
}

// Clean returns the rule with known names only, each once, in the order
// given; the lists are never nil. A role in the form of a custom role
// stays although this process may not know it (yet): a save checks the
// roles against those that exist (TwoFactorRoleChoice).
func (p TwoFactorPolicy) Clean() TwoFactorPolicy {
	return TwoFactorPolicy{
		Roles:            uniqueWhere(p.Roles, func(role string) bool { return TwoFactorRoleChoice(role) || CustomRoleName(role) }),
		Organizations:    uniqueWhere(p.Organizations, func(id string) bool { return id != "" && len(id) <= 200 }),
		TrustedProviders: uniqueWhere(p.TrustedProviders, TwoFactorProviderChoice),
	}
}

func uniqueWhere(list []string, keep func(string) bool) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range list {
		v = strings.TrimSpace(v)
		if !keep(v) || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// Empty reports whether the rule requires nothing of anyone.
func (p TwoFactorPolicy) Empty() bool { return len(p.Roles) == 0 && len(p.Organizations) == 0 }

// Covers reports whether the rule names the role or one of the
// organizations. The old role "admin" is the super admin.
func (p TwoFactorPolicy) Covers(role string, organizations []string) bool {
	if role == RoleAdmin {
		role = RoleSuperAdmin
	}
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	for _, want := range p.Organizations {
		for _, org := range organizations {
			if org == want {
				return true
			}
		}
	}
	return false
}

// Trusts reports whether a sign-in by method meets the rule without a
// factor of NeoDesk: its identity provider is trusted to ask for one.
func (p TwoFactorPolicy) Trusts(method string) bool {
	if method == SignInLocal || method == "" {
		return false
	}
	for _, t := range p.TrustedProviders {
		if t == method {
			return true
		}
	}
	return false
}

// RequiresOf reports whether the rule requires a factor of NeoDesk of an
// account of the role and organizations that signs in by method.
func (p TwoFactorPolicy) RequiresOf(role string, organizations []string, method string) bool {
	return p.Covers(role, organizations) && !p.Trusts(method)
}

// SignInMethodOf is how an account of the provider (users.auth_provider)
// signs in with its password or its identity provider. An account made by
// SCIM signs in with SAML or OIDC; "scim" stands for both, and Trusts it
// only where both are trusted.
func SignInMethodOf(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", SignInLocal:
		return SignInLocal
	case SignInLDAP:
		return SignInLDAP
	case SignInOIDC:
		return SignInOIDC
	case SignInSAML:
		return SignInSAML
	}
	return "scim"
}

// RequiresOfProvider is RequiresOf for an account by its provider, where
// the sign-in at hand is not known (the users list, a reset): an account
// made by SCIM may sign in with SAML or OIDC, so the rule requires a
// factor unless both are trusted.
func (p TwoFactorPolicy) RequiresOfProvider(role string, organizations []string, provider string) bool {
	method := SignInMethodOf(provider)
	if method == "scim" {
		return p.Covers(role, organizations) && !(p.Trusts(SignInOIDC) && p.Trusts(SignInSAML))
	}
	return p.RequiresOf(role, organizations, method)
}
