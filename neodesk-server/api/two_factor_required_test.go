package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// TestMandatoryTwoFactorAtTheAPI: with two-factor sign-in mandatory, the
// API's sign-in and the desktop client's refuse a local account that has
// none yet, with a clear answer and no token, since they have no step for
// the set-up. An account that has it and a directory account are not
// refused for it (A153).
func TestMandatoryTwoFactorAtTheAPI(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("required-2fa-test-secret", time.Hour))
	if err := database.CreateUser(&db.User{Username: "sam", PasswordHash: mustHash(t, "sam-pass-1"), Role: auth.RoleOperator}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(&db.User{Username: "tia", PasswordHash: mustHash(t, "tia-pass-1"), Role: auth.RoleOperator,
		TOTPSecret: auth.GenerateTOTPSecret(), TOTPEnabled: true}); err != nil {
		t.Fatal(err)
	}
	const due = `{"code":"totp_setup_required","error":"Two-factor sign-in is required for this account. Sign in to the web console once to set it up."}`
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"sam","password":"sam-pass-1"}`, nil); status != http.StatusOK {
		t.Fatalf("switch off: %d %s", status, body)
	}
	if err := database.SetConfig(configRequireTwoFactor, "true"); err != nil {
		t.Fatal(err)
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"sam","password":"sam-pass-1"}`, nil); status != http.StatusForbidden || body != due {
		t.Errorf("API sign-in: %d %s", status, body)
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/login", `{"username":"sam","password":"sam-pass-1","id":"DEVSAM1","uuid":"uuid-sam"}`, nil); status != http.StatusForbidden || body != due {
		t.Errorf("client sign-in: %d %s", status, body)
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"tia","password":"tia-pass-1"}`, nil); status != http.StatusOK {
		t.Errorf("account with two-factor sign-in: %d %s", status, body)
	}
	if srv.twoFactorSetupDue(&db.User{Username: "dir", AuthProvider: db.AuthProviderLDAP}) {
		t.Error("a directory account is held to the switch")
	}
}

// TestMandatoryTwoFactorLeavesProAccounts: a Pro license account signs in
// only through this API and the desktop client; the web console, where
// two-factor sign-in is set up, refuses it. The switch leaves it alone, as
// it leaves directory and single sign-on accounts to their provider, so it
// is not locked out (BUGS L222).
func TestMandatoryTwoFactorLeavesProAccounts(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("required-2fa-pro-test-secret", time.Hour))
	if err := database.CreateUser(&db.User{Username: "lic", PasswordHash: mustHash(t, "lic-pass-1"), Role: auth.RolePro}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetConfig(configRequireTwoFactor, "true"); err != nil {
		t.Fatal(err)
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"lic","password":"lic-pass-1"}`, nil); status != http.StatusOK {
		t.Errorf("API sign-in of the Pro account: %d %s", status, body)
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/login", `{"username":"lic","password":"lic-pass-1","id":"DEVLIC1","uuid":"uuid-lic"}`, nil); status != http.StatusOK {
		t.Errorf("client sign-in of the Pro account: %d %s", status, body)
	}
}

// rulesDB is a database whose accounts have the sign-in rules of rules,
// as the web console's table would give them.
type rulesDB struct {
	db.Database
	rules map[string]db.AccountSignInRules
}

func (r rulesDB) AccountSignInRules(userID int64) (db.AccountSignInRules, error) {
	users, err := r.ListUsers()
	if err != nil {
		return db.AccountSignInRules{}, err
	}
	for _, u := range users {
		if u.ID == userID {
			return r.rules[u.Username], nil
		}
	}
	return db.AccountSignInRules{}, nil
}

// TestAccountRulesAtTheAPI: an account the web console's admin required a
// new password of, or two-factor sign-in of, cannot sign in through the
// API or the desktop client until it did that in the web console: the
// answer says so with its own code and carries no token. A directory
// account is left to its directory.
func TestAccountRulesAtTheAPI(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("account-rules-test-secret", time.Hour))
	for _, name := range []string{"pat", "quin", "ron"} {
		if err := database.CreateUser(&db.User{Username: name, PasswordHash: mustHash(t, name+"-pass-1"), Role: auth.RoleOperator}); err != nil {
			t.Fatal(err)
		}
	}
	srv.db = rulesDB{Database: database, rules: map[string]db.AccountSignInRules{
		"pat":  {MustChangePassword: true},
		"quin": {TwoFactorRequired: true},
	}}
	const change = `{"code":"password_change_required","error":"This account must choose a new password. Sign in to the web console once to set it."}`
	const setup = `{"code":"totp_setup_required","error":"Two-factor sign-in is required for this account. Sign in to the web console once to set it up."}`
	for _, c := range []struct{ name, want string }{{"pat", change}, {"quin", setup}} {
		if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"`+c.name+`","password":"`+c.name+`-pass-1"}`, nil); status != http.StatusForbidden || body != c.want {
			t.Errorf("API sign-in of %s: %d %s", c.name, status, body)
		}
		if status, body := listenerCall(t, srv, http.MethodPost, "/api/login", `{"username":"`+c.name+`","password":"`+c.name+`-pass-1","id":"DEV`+c.name+`1","uuid":"uuid-`+c.name+`"}`, nil); status != http.StatusForbidden || body != c.want {
			t.Errorf("client sign-in of %s: %d %s", c.name, status, body)
		}
	}
	if status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"ron","password":"ron-pass-1"}`, nil); status != http.StatusOK {
		t.Errorf("an account without rules: %d %s", status, body)
	}
	if srv.passwordChangeDue(&db.User{Username: "pat", AuthProvider: db.AuthProviderLDAP}) {
		t.Error("a directory account is held to the rule")
	}
}

// TestPasskeyAccountsAtTheAPI: an account whose only second factor is a
// passkey, or whose role must use one, can't sign in through the API or
// the desktop client's password sign-in, which can't ask for a passkey:
// the answer names the web console (Sign in with NeoDesk). An account
// with the app's code as well signs in with it as before; required
// two-factor sign-in counts a passkey as the account's second factor.
func TestPasskeyAccountsAtTheAPI(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("passkey-rules-test-secret", time.Hour))
	for _, name := range []string{"pia", "otto", "ron"} {
		role := auth.RoleViewer
		if name == "otto" {
			role = auth.RoleOperator
		}
		if err := database.CreateUser(&db.User{Username: name, PasswordHash: mustHash(t, name+"-pass-1"), Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	srv.db = rulesDB{Database: database, rules: map[string]db.AccountSignInRules{
		"pia": {Passkeys: 1},
		// A passkey is the second factor where two-factor sign-in is required
		"ron": {Passkeys: 1, TwoFactorRequired: false},
	}}
	const due = `{"code":"passkey_required","error":"This account signs in with a passkey or security key. Sign in through the web console instead (Sign in with NeoDesk in the desktop app)."}`
	check := func(name string, wantStatus int, want string) {
		t.Helper()
		status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"`+name+`","password":"`+name+`-pass-1"}`, nil)
		if status != wantStatus || (want != "" && body != want) {
			t.Errorf("API sign-in of %s: %d %s", name, status, body)
		}
		status, body = listenerCall(t, srv, http.MethodPost, "/api/login", `{"username":"`+name+`","password":"`+name+`-pass-1","id":"DEV`+name+`1","uuid":"uuid-`+name+`"}`, nil)
		if status != wantStatus || (want != "" && body != want) {
			t.Errorf("client sign-in of %s: %d %s", name, status, body)
		}
	}
	check("pia", http.StatusForbidden, due)
	check("otto", http.StatusOK, "")
	if err := database.SetConfig(configPasskeyRoles, `["operator"]`); err != nil {
		t.Fatal(err)
	}
	check("otto", http.StatusForbidden, due)
	if err := database.SetConfig(configRequireTwoFactor, "true"); err != nil {
		t.Fatal(err)
	}
	if srv.twoFactorSetupDue(&db.User{ID: mustUserID(t, database, "ron"), Username: "ron", Role: auth.RoleViewer}) {
		t.Error("an account with a passkey must set up the app where two-factor sign-in is required")
	}
}

func mustUserID(t *testing.T, database db.Database, name string) int64 {
	t.Helper()
	u, err := database.GetUser(name)
	if err != nil || u == nil {
		t.Fatalf("user %s: %v", name, err)
	}
	return u.ID
}

// TestTwoFactorRuleByRoleAndOrganizationAtTheAPI: the rule that requires
// two-factor sign-in of a role's accounts and an organization's members
// holds at the API's sign-in and the desktop client's as at the web
// console: an account it covers that has no second factor is refused, one
// it doesn't cover is not. It covers directory accounts too, unless the
// admin trusts the directory to ask for a second factor itself; single
// sign-on accounts don't sign in here with a password.
func TestTwoFactorRuleByRoleAndOrganizationAtTheAPI(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("two-factor-rule-test-secret", time.Hour))
	for _, u := range []struct{ name, role string }{{"sam", auth.RoleOperator}, {"vic", auth.RoleViewer}, {"mia", auth.RoleViewer}} {
		if err := database.CreateUser(&db.User{Username: u.name, PasswordHash: mustHash(t, u.name+"-pass-1"), Role: u.role}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CreateOrganization(&db.Organization{ID: "org-a", Name: "Alpha", Slug: "alpha", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.LinkUserToOrg("org-a", mustUserID(t, database, "mia"), "member"); err != nil {
		t.Fatal(err)
	}
	if err := database.SetConfig(auth.TwoFactorPolicyKey, `{"roles":["operator"],"organizations":["org-a"]}`); err != nil {
		t.Fatal(err)
	}
	const due = `{"code":"totp_setup_required","error":"Two-factor sign-in is required for this account. Sign in to the web console once to set it up."}`
	for _, c := range []struct {
		name   string
		status int
	}{{"sam", http.StatusForbidden}, {"mia", http.StatusForbidden}, {"vic", http.StatusOK}} {
		status, body := listenerCall(t, srv, http.MethodPost, "/api/auth/login", `{"username":"`+c.name+`","password":"`+c.name+`-pass-1"}`, nil)
		if status != c.status || (c.status == http.StatusForbidden && body != due) {
			t.Errorf("API sign-in of %s: %d %s", c.name, status, body)
		}
		status, body = listenerCall(t, srv, http.MethodPost, "/api/login", `{"username":"`+c.name+`","password":"`+c.name+`-pass-1","id":"DEV`+c.name+`1","uuid":"uuid-`+c.name+`"}`, nil)
		if status != c.status || (c.status == http.StatusForbidden && body != due) {
			t.Errorf("client sign-in of %s: %d %s", c.name, status, body)
		}
	}
	dir := &db.User{Username: "dir", Role: auth.RoleOperator, AuthProvider: db.AuthProviderLDAP}
	if !srv.twoFactorSetupDue(dir) {
		t.Error("the rule leaves a directory account of its role alone")
	}
	if srv.twoFactorSetupDue(&db.User{Username: "sso", Role: auth.RoleOperator, AuthProvider: db.AuthProviderOIDC}) {
		t.Error("a single sign-on account is refused a password sign-in it has not")
	}
	if err := database.SetConfig(auth.TwoFactorPolicyKey, `{"roles":["operator"],"trusted_providers":["ldap"]}`); err != nil {
		t.Fatal(err)
	}
	if srv.twoFactorSetupDue(dir) {
		t.Error("a trusted directory's account is held to the rule")
	}
}

// TestClientSingleSignOnUnderTheTwoFactorRule: the RustDesk client's own
// single sign-on can't ask for a second factor of NeoDesk, so an account
// the rule by role and organization covers gets no session from it and is
// told to sign in with NeoDesk, unless the admin trusts the identity
// provider to ask for a second factor. A role that must use a passkey is
// refused the same way.
func TestClientSingleSignOnUnderTheTwoFactorRule(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetJWTManager(auth.NewJWTManager("client-sso-rule-test-secret", time.Hour))
	user := &db.User{Username: "sso-sam", PasswordHash: "x", Role: auth.RoleOperator, AuthProvider: db.AuthProviderOIDC}
	if err := database.CreateUser(user); err != nil {
		t.Fatal(err)
	}
	p := auth.NewOIDCProvider(&auth.OIDCConfig{Enabled: true, ClientID: "c", AuthorizationURL: "https://idp.example.com/a", RedirectURL: "http://localhost/cb"})
	t.Cleanup(p.Close)
	srv.oidcProvider = p
	signIn := func(device string) (page string, status int, poll string) {
		t.Helper()
		_, code, err := p.BuildClientAuthURL(device, "uuid-"+device, auth.ClientDeviceInfo{})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.finishClientOIDCCallback(rec, httptest.NewRequest(http.MethodGet, "/api/oidc/callback", nil),
			&auth.OIDCResult{Authenticated: true, Username: "sso-sam", Role: auth.RoleOperator, State: code, Flow: auth.OIDCFlowClient},
			&auth.OIDCConfig{AllowSignup: true})
		status, poll = listenerCall(t, srv, http.MethodGet, "/api/oidc/auth-query?code="+code+"&id="+device+"&uuid=uuid-"+device, "", nil)
		return rec.Body.String(), status, poll
	}
	if _, status, poll := signIn("DEVSSO1"); status != http.StatusOK || !strings.Contains(poll, `"access_token"`) {
		t.Fatalf("without the rule: %d %s", status, poll)
	}
	if err := database.SetConfig(auth.TwoFactorPolicyKey, `{"roles":["operator"]}`); err != nil {
		t.Fatal(err)
	}
	page, _, poll := signIn("DEVSSO2")
	if !strings.Contains(page, "Sign in with NeoDesk") || strings.Contains(poll, `"access_token"`) {
		t.Errorf("under the rule: page %q, poll %s", page, poll)
	}
	if err := database.SetConfig(auth.TwoFactorPolicyKey, `{"roles":["operator"],"trusted_providers":["oidc"]}`); err != nil {
		t.Fatal(err)
	}
	if _, status, poll := signIn("DEVSSO3"); status != http.StatusOK || !strings.Contains(poll, `"access_token"`) {
		t.Errorf("trusted provider: %d %s", status, poll)
	}
	if err := database.SetConfig(configPasskeyRoles, `["operator"]`); err != nil {
		t.Fatal(err)
	}
	if _, _, poll := signIn("DEVSSO4"); strings.Contains(poll, `"access_token"`) {
		t.Errorf("a role that must use a passkey: %s", poll)
	}
}
