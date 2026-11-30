package auth_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The steps of a sign-in are audit entries, so they reach the audit log's
// forwarding: the password step of an account with a second factor, and
// a single sign-on the console refuses after the provider let it through.
func TestSignInStepsAreAudited(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		alice := w.addUser(user{name: "alice", totpEnabled: true, totpSecret: totpSecret, recoveryCodes: recoveryCodes})
		a := w.agent()
		want(t, "password step", a.post("/api/auth/login", login("alice", password)), http.StatusOK, secondFactorDue)
		equal(t, "audit after the password step", w.audit(), []string{
			fmt.Sprintf("login_second_factor|Password accepted, second factor due; ip=127.0.0.1; ua=auth-test/1|127.0.0.1|%d", alice),
		})

		w.addUser(user{name: "carol", role: "operator", provider: "ldap"})
		w.api.json("POST /api/auth/oidc/exchange", 200, `{"token":"t","username":"carol","role":"viewer"}`)
		w.agent().holdsCode("c").get("/api/auth/oidc/session?code=c")
		w.api.json("POST /api/auth/oidc/exchange", 200, `{"username":"x"}`)
		w.agent().holdsCode("c").get("/api/auth/oidc/session?code=c")
		rows := w.audit()
		if len(rows) != 3 || rows[1] != "login_failed|OIDC username collision: c***l; ip=127.0.0.1|127.0.0.1|0" ||
			!strings.HasPrefix(rows[2], "login_failed|OIDC sign-in refused: the code was not accepted; ip=127.0.0.1|") {
			t.Fatalf("audit after refused single sign-ons: %q", rows)
		}
	})
}
