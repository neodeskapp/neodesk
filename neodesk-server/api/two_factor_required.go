package api

import (
	"encoding/json"
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// configRequireTwoFactor is the server_config key of the switch that makes
// two-factor sign-in mandatory for local accounts (Settings, Sign-in,
// "Require two-factor sign-in" in the web console). Directory and single
// sign-on accounts are left to their provider. Pro license accounts are
// left out too: the web console, where the set-up happens, refuses them.
const configRequireTwoFactor = "require_two_factor"

// twoFactorSetupDue reports whether the account may not sign in here yet:
// the switch is on and it is a local account without two-factor sign-in.
// It sets it up at its next password sign-in to the web console; this API
// and the desktop client have no step for that.
func (s *Server) twoFactorSetupDue(user *db.User) bool {
	if user == nil || user.TOTPEnabled || s.db == nil || auth.IsProRole(user.Role) {
		return false
	}
	if provider := user.AuthProvider; provider != "" && provider != db.AuthProviderLocal {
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
	value, err := s.db.GetConfig(configRequireTwoFactor)
	return err == nil && value == "true"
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
