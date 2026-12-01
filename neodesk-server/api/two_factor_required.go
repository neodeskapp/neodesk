package api

import (
	"encoding/json"
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// configRequireTwoFactor is the server_config key of the switch that makes
// two-factor sign-in mandatory for local accounts (Settings, Sign-in,
// "Require two-factor sign-in" in the web console). The rule by role and
// organization (auth.TwoFactorPolicyKey) covers directory accounts too.
const configRequireTwoFactor = "require_two_factor"

// twoFactorSetupDue reports whether the account may not sign in here yet:
// two-factor sign-in is required of it and it has none. It sets it up at
// its next password sign-in to the web console; this API and NeoDesk
// Desktop have no step for that. The rules are the web console's
// (console/authn): the switch for local accounts, the account's own rule,
// and the rule by role and organization (auth.TwoFactorPolicyKey) for
// local and directory accounts, unless the admin trusts the directory to
// ask for a second factor itself. Pro license accounts are left out.
func (s *Server) twoFactorSetupDue(user *db.User) bool {
	if user == nil || user.TOTPEnabled || s.db == nil || auth.IsProRole(user.Role) {
		return false
	}
	method := auth.SignInMethodOf(user.AuthProvider)
	if method != auth.SignInLocal && method != auth.SignInLDAP {
		return false
	}
	// A passkey is a second factor: the account has one. The web
	// console's admins can require it of one account
	if rules, err := s.db.AccountSignInRules(user.ID); err == nil {
		if rules.Passkeys > 0 {
			return false
		}
		if rules.TwoFactorRequired {
			return true
		}
	}
	if method == auth.SignInLocal {
		if value, err := s.db.GetConfig(configRequireTwoFactor); err == nil && value == "true" {
			return true
		}
	}
	value, err := s.db.GetConfig(auth.TwoFactorPolicyKey)
	if err != nil || value == "" {
		return false
	}
	policy := auth.ParseTwoFactorPolicy(value)
	if policy.Empty() || policy.Trusts(method) {
		return false
	}
	var orgIDs []string
	if orgs, err := s.db.ListUserOrganizations(user.ID); err == nil {
		for _, o := range orgs {
			orgIDs = append(orgIDs, o.ID)
		}
	}
	return policy.RequiresOf(user.Role, orgIDs, method)
}

// passwordChangeDue reports whether the account may not sign in here yet:
// an admin of the web console required a new password of the local
// account (or gave it a temporary one), which it chooses at its next
// sign-in to the web console.
func (s *Server) passwordChangeDue(user *db.User) bool {
	if user == nil || s.db == nil {
		return false
	}
	if provider := user.AuthProvider; provider != "" && provider != db.AuthProviderLocal {
		return false
	}
	rules, err := s.db.AccountSignInRules(user.ID)
	return err == nil && rules.MustChangePassword
}

// writePasswordChangeDue answers a sign-in that passwordChangeDue refuses.
func writePasswordChangeDue(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "This account must choose a new password. Sign in to the web console once to set it.",
		"code":  "password_change_required",
	})
}

// writeTwoFactorSetupDue answers a sign-in that twoFactorSetupDue refuses.
func writeTwoFactorSetupDue(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "Two-factor sign-in is required for this account. Sign in to the web console once to set it up.",
		"code":  "totp_setup_required",
	})
}

// configPasskeyRoles is the server_config key of the roles whose accounts
// must sign in with a passkey or security key (Settings, Sign-in, in the
// web console; console/authn PasskeyRequiredRolesKey).
const configPasskeyRoles = "passkey_required_roles"

// passkeyDue reports whether the account signs in with a passkey, which
// this API and the desktop client's password sign-in can't ask for: its
// only second factor is a passkey, or its role must use one. It signs in
// through the web console instead (the desktop app's Sign in with
// NeoDesk goes there).
func (s *Server) passkeyDue(user *db.User) bool {
	if user == nil || s.db == nil || auth.IsProRole(user.Role) {
		return false
	}
	if rules, err := s.db.AccountSignInRules(user.ID); err == nil && rules.Passkeys > 0 && !user.TOTPEnabled {
		return true
	}
	value, err := s.db.GetConfig(configPasskeyRoles)
	if err != nil || value == "" {
		return false
	}
	var roles []string
	if json.Unmarshal([]byte(value), &roles) != nil {
		return false
	}
	role := user.Role
	if role == auth.RoleAdmin {
		role = auth.RoleSuperAdmin
	}
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// writePasskeyDue answers a sign-in that passkeyDue refuses.
func writePasskeyDue(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "This account signs in with a passkey or security key. Sign in through the web console instead (Sign in with NeoDesk in the desktop app).",
		"code":  "passkey_required",
	})
}

// singleSignOnFactorDue reports whether a single sign-on by method
// (auth.SignInOIDC) may not end in a client session here: the rule by role
// and organization requires a second factor of NeoDesk of the account and
// the admin does not trust the identity provider to ask for one, or the
// account's role must sign in with a passkey. The RustDesk client's own
// single sign-on can ask for neither; Sign in with NeoDesk goes through
// the web console, which does. Pro license accounts are left out, as at
// the password sign-in.
func (s *Server) singleSignOnFactorDue(user *db.User, method string) bool {
	if user == nil || s.db == nil || auth.IsProRole(user.Role) {
		return false
	}
	if value, err := s.db.GetConfig(auth.TwoFactorPolicyKey); err == nil && value != "" {
		if policy := auth.ParseTwoFactorPolicy(value); !policy.Empty() && !policy.Trusts(method) {
			var orgIDs []string
			if orgs, err := s.db.ListUserOrganizations(user.ID); err == nil {
				for _, o := range orgs {
					orgIDs = append(orgIDs, o.ID)
				}
			}
			if policy.RequiresOf(user.Role, orgIDs, method) {
				return true
			}
		}
	}
	value, err := s.db.GetConfig(configPasskeyRoles)
	if err != nil || value == "" {
		return false
	}
	var roles []string
	if json.Unmarshal([]byte(value), &roles) != nil {
		return false
	}
	role := user.Role
	if role == auth.RoleAdmin {
		role = auth.RoleSuperAdmin
	}
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// singleSignOnFactorMessage is what the RustDesk client's single sign-on
// page says when singleSignOnFactorDue refuses it.
const singleSignOnFactorMessage = "This account must sign in with a second factor of NeoDesk. In RustDesk, choose Sign in with NeoDesk instead: it signs you in through the web console, which asks for it."
