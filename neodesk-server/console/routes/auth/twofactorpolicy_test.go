package auth_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/passkeys/passkeytest"
)

// twoFactorPolicy saves the rule by role and organization of Settings,
// Sign-in, as the server keeps it.
func twoFactorPolicy(w *world, policy string) { setConfig(w, "two_factor_policy", policy) }

// member makes the account a member of the organization, in the tables
// the signal server keeps (a console-only test database lacks them).
func member(w *world, org string, userID int64) {
	w.exec(`CREATE TABLE IF NOT EXISTS organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL)`)
	w.exec(`CREATE TABLE IF NOT EXISTS org_users (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, username TEXT NOT NULL, server_user_id BIGINT DEFAULT 0)`)
	if w.int(`SELECT COUNT(*) FROM organizations WHERE id = ?`, org) == 0 {
		w.exec(`INSERT INTO organizations (id, name, slug) VALUES (?, ?, ?)`, org, "Org "+org, org)
	}
	w.exec(`INSERT INTO org_users (id, org_id, username, server_user_id) VALUES (?, ?, ?, ?)`, fmt.Sprintf("%s-%d", org, userID), org, fmt.Sprintf("u%d", userID), userID)
}

// requiredTOTPSetup sets the app up in the session that waits for it and
// returns the answer of the first code, which ends the sign-in.
func requiredTOTPSetup(t *testing.T, a *agent) answer {
	t.Helper()
	res := a.post("/api/auth/totp/required/setup", `{}`)
	var setup struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(res.body), &setup); res.status != http.StatusOK || err != nil || setup.Secret == "" {
		t.Fatalf("set-up: %d %s", res.status, res.body)
	}
	return a.post("/api/auth/totp/required/enable", fmt.Sprintf(`{"code":%q}`, currentCode(t, setup.Secret)))
}

// The rule by role and the rule by organization require two-factor
// sign-in of local accounts, which the server-wide switch alone did
// before: the password step asks for the set-up. Other roles and
// non-members sign in as before.
func TestTwoFactorRequiredByRoleAndOrganization(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		w.addUser(user{name: "olga", role: "operator"})
		w.addUser(user{name: "vic", role: "viewer"})
		mia := w.addUser(user{name: "mia", role: "viewer"})
		member(w, "org-a", mia)
		twoFactorPolicy(w, `{"roles":["operator"],"organizations":["org-a"]}`)

		const setupDue = `{"success":true,"totpSetupRequired":true}`
		want(t, "a role the rule names", w.agent().post("/api/auth/login", login("olga", password)), http.StatusOK, setupDue)
		want(t, "a member of an organization the rule names", w.agent().post("/api/auth/login", login("mia", password)), http.StatusOK, setupDue)
		w.agent().signIn("vic")

		// The old role name of the super admin is the super admin
		w.addUser(user{name: "root", role: "admin"})
		twoFactorPolicy(w, `{"roles":["super_admin"]}`)
		want(t, "the old admin role", w.agent().post("/api/auth/login", login("root", password)), http.StatusOK, setupDue)

		// A local password is never trusted: trusting every identity
		// provider changes nothing for a local account
		twoFactorPolicy(w, `{"roles":["operator"],"trusted_providers":["oidc","saml","ldap"]}`)
		a := w.agent()
		want(t, "trusted providers and a local account", a.post("/api/auth/login", login("olga", password)), http.StatusOK, setupDue)
		if res := requiredTOTPSetup(t, a); res.status != http.StatusOK || !strings.Contains(res.body, `"recoveryCodes"`) {
			t.Fatalf("first code: %d %s", res.status, res.body)
		}
		want(t, "next time the code", w.agent().post("/api/auth/login", login("olga", password)), http.StatusOK, secondFactorDue)
	})
}

// A single sign-on (OIDC) of an account two-factor sign-in is required of
// does not end in a session: the sign-in page goes on with the set-up of
// a second factor of NeoDesk, and the session it ends in is that of a
// single sign-on (its method and the signal server's token). Next time
// the account gives its code. A trusted provider signs in as before.
func TestSingleSignOnMeetsTwoFactorRule(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		w.provider(`"token":"go-jwt","username":"sso-ops","role":"operator"`)
		twoFactorPolicy(w, `{"roles":["operator"]}`)

		a := w.agent()
		want(t, "nothing pending before", a.get("/api/auth/pending"), http.StatusBadRequest, noPendingSignIn)
		res := singleSignOn(t, a, "/devices")
		if res.status != http.StatusFound || res.header.Get("Location") != "/login?continue=1&return=%2Fdevices" {
			t.Fatalf("session route: %d %q %s", res.status, res.header.Get("Location"), res.body)
		}
		want(t, "not signed in yet", a.get("/api/auth/verify"), http.StatusUnauthorized, notSignedIn)
		want(t, "the step the page goes on with", a.get("/api/auth/pending"), http.StatusOK, `{"success":true,"totpSetupRequired":true,"singleSignOn":"oidc"}`)
		id := w.int(`SELECT id FROM users WHERE username = 'sso-ops'`)
		if rows := w.audit(); len(rows) == 0 || !strings.HasPrefix(rows[len(rows)-1], "login_second_factor|Single sign-on (OIDC) accepted, two-factor sign-in required, set-up due") {
			t.Errorf("audit: %v", rows)
		}

		if res := requiredTOTPSetup(t, a); res.status != http.StatusOK || !strings.Contains(res.body, `"recoveryCodes"`) {
			t.Fatalf("first code: %d %s", res.status, res.body)
		}
		if got := a.get("/api/auth/verify"); got.status != http.StatusOK {
			t.Fatalf("signed in after the set-up: %d %s", got.status, got.body)
		}
		ssoSession := regexp.MustCompile(`"username":"sso-ops","role":"operator","goToken":"go-jwt","authMethod":"oidc"\}$|"authMethod":"oidc","goToken":"go-jwt","username":"sso-ops","role":"operator"\}$`)
		if stored := w.stored(a); !ssoSession.MatchString(stored) || !strings.Contains(stored, fmt.Sprintf(`"userId":%d`, id)) {
			t.Errorf("stored session:\n%s", stored)
		}

		// Next time the code, then the session
		b := w.agent()
		if res := singleSignOn(t, b, ""); res.header.Get("Location") != "/login?continue=1" {
			t.Fatalf("second sign-on: %q", res.header.Get("Location"))
		}
		want(t, "the code is due", b.get("/api/auth/pending"), http.StatusOK, `{"success":true,"totpRequired":true,"methods":["totp","recovery"],"singleSignOn":"oidc"}`)
		secret := w.text(`SELECT totp_secret FROM users WHERE id = ?`, id)
		res = b.post("/api/auth/totp/verify", fmt.Sprintf(`{"code":%q}`, currentCode(t, secret)))
		if res.status != http.StatusOK || !strings.Contains(res.body, `"username":"sso-ops"`) {
			t.Fatalf("code: %d %s", res.status, res.body)
		}
		if stored := w.stored(b); !ssoSession.MatchString(stored) {
			t.Errorf("stored session after the code:\n%s", stored)
		}

		// The provider is trusted to ask for a second factor itself
		twoFactorPolicy(w, `{"roles":["operator"],"trusted_providers":["oidc"]}`)
		if res := singleSignOn(t, w.agent(), "/devices"); res.header.Get("Location") != "/devices" {
			t.Errorf("trusted provider: %q", res.header.Get("Location"))
		}
		// A role the rule does not name
		twoFactorPolicy(w, `{"roles":["viewer"]}`)
		if res := singleSignOn(t, w.agent(), ""); res.header.Get("Location") != "/" {
			t.Errorf("another role: %q", res.header.Get("Location"))
		}
	})
}

// A single sign-on meets the rule with a passkey as well as with the app,
// and the role that must use a passkey adds one after a single sign-on
// too (before, single sign-on skipped it).
func TestSingleSignOnPasskeySecondFactor(t *testing.T) {
	eachWorld(t, behindProxy, func(t *testing.T, w *world) {
		w.provider(`"token":"go-jwt","username":"sso-ops","role":"operator"`)
		mia := w.addUser(user{name: "sso-ops", role: "operator", provider: "oidc", hash: "!"})
		member(w, "org-b", mia)
		twoFactorPolicy(w, `{"organizations":["org-b"]}`)

		a := w.passkeyAgent()
		if res := singleSignOn(t, a, ""); res.header.Get("Location") != "/login?continue=1" {
			t.Fatalf("session route: %q", res.header.Get("Location"))
		}
		key := passkeytest.New(passkeyOrigin)
		res := addPasskey(t, a, key, "Laptop", `{}`)
		if res.status != http.StatusOK || !strings.Contains(res.body, `"username":"sso-ops"`) || !strings.Contains(res.body, `"recoveryCodes"`) {
			t.Fatalf("passkey instead of the app: %d %s", res.status, res.body)
		}
		if stored := w.stored(a); !strings.Contains(stored, `"authMethod":"oidc"`) {
			t.Errorf("stored session:\n%s", stored)
		}
		want(t, "the set-up is over", a.post("/api/auth/totp/required/setup", `{}`), http.StatusBadRequest, noPendingSignIn)

		// Next time the passkey is the second factor
		b := w.passkeyAgent()
		singleSignOn(t, b, "")
		want(t, "the passkey is due", b.get("/api/auth/pending"), http.StatusOK, `{"success":true,"totpRequired":true,"methods":["passkey","recovery"],"singleSignOn":"oidc"}`)
		if res := passkeyStep(t, b, key, "/api/auth/passkeys/signin/options", "/api/auth/passkeys/signin", `"step":"second"`); res.status != http.StatusOK {
			t.Fatalf("passkey step: %d %s", res.status, res.body)
		}
		if got := b.get("/api/auth/verify"); got.status != http.StatusOK {
			t.Fatalf("signed in: %d %s", got.status, got.body)
		}

		// The role that must use a passkey, without the rule
		w.provider(`"token":"go-jwt-2","username":"sso-new","role":"viewer"`)
		twoFactorPolicy(w, `{}`)
		setConfig(w, "passkey_required_roles", `["viewer"]`)
		c := w.passkeyAgent()
		if res := singleSignOn(t, c, ""); res.header.Get("Location") != "/login?continue=1" {
			t.Fatalf("passkey role: %q", res.header.Get("Location"))
		}
		want(t, "the passkey the role requires", c.get("/api/auth/pending"), http.StatusOK, `{"success":true,"passkeySetupRequired":true,"singleSignOn":"oidc"}`)
	})
}

// SAML takes the same way as OIDC, unless it is trusted.
func TestSAMLMeetsTwoFactorRule(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		idp := samlWorld(t, w, true)
		// ada gets server_admin from the group map
		twoFactorPolicy(w, `{"roles":["server_admin"],"trusted_providers":["oidc"]}`)
		a := w.agent()
		res := samlSignIn(t, a, idp, "/api/auth/saml/login?return=/devices")
		if res.status != http.StatusFound || res.header.Get("Location") != "/login?continue=1&return=%2Fdevices" {
			t.Fatalf("ACS: %d %q %s", res.status, res.header.Get("Location"), res.body)
		}
		want(t, "the step", a.get("/api/auth/pending"), http.StatusOK, `{"success":true,"totpSetupRequired":true,"singleSignOn":"saml"}`)
		if res := requiredTOTPSetup(t, a); res.status != http.StatusOK {
			t.Fatalf("first code: %d %s", res.status, res.body)
		}
		if stored := w.stored(a); !strings.Contains(stored, `"authMethod":"saml"`) {
			t.Errorf("stored session:\n%s", stored)
		}

		twoFactorPolicy(w, `{"roles":["server_admin"],"trusted_providers":["saml"]}`)
		if res := samlSignIn(t, w.agent(), idp, "/api/auth/saml/login?return=/devices"); res.header.Get("Location") != "/devices" {
			t.Errorf("trusted SAML: %q", res.header.Get("Location"))
		}
	})
}

// A password sign-in on a browser that left a single sign-on waiting does
// not take that sign-on's session fields.
func TestHeldSingleSignOnStaysWithItsAccount(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		w.provider(`"token":"go-jwt","username":"sso-ops","role":"operator"`)
		twoFactorPolicy(w, `{"roles":["operator"]}`)
		w.addUser(user{name: "vic", role: "viewer"})
		a := w.agent()
		singleSignOn(t, a, "")
		a.signIn("vic")
		if stored := w.stored(a); strings.Contains(stored, "goToken") || strings.Contains(stored, "authMethod") {
			t.Errorf("the password sign-in took the single sign-on's fields:\n%s", stored)
		}
	})
}
