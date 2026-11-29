package authn

import (
	"context"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// A SAML account signs in only through its identity provider (#212): a
// password sign-in of it is refused even with the right password, and the
// password is not handed to the signal server.
func TestSAMLAccountsCannotSignInWithAPassword(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		s, stub, _ := testService(t, db, nil)
		for _, provider := range []string{"saml", " SAML "} {
			name := "sam" + itoa(len(provider))
			addUser(t, s, name, "Right-Password-1", "operator", provider)
			stub.load(&goScript{})
			outcome, err := s.Authenticate(ctx, name, "Right-Password-1")
			if err != nil || outcome.User != nil || outcome.IsFailure() {
				t.Errorf("provider %q, right password: %+v, %v; want the plain refusal", provider, outcome, err)
			}
			for _, call := range stub.calls {
				if call.Path == "/api/auth/login" {
					t.Errorf("provider %q: the password went to the signal server", provider)
				}
			}
		}
	})
}
