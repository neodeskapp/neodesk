package users_test

import (
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
)

// The user groups list fills the folder, group and strategy dialogs of All
// devices, so it answers the accounts that edit devices, the technician
// too, whose role no longer reads Users (no user.view); the Users list
// itself stays refused to it.
func TestTechnicianReadsUserGroupsNotUsers(t *testing.T) {
	w := routetest.New(t, routetest.Options{API: routetest.NewAPI()})
	for role, want := range map[string]int{"operator": 200, "global_admin": 200, "server_admin": 200, "viewer": 403, "guest_issuer": 403} {
		if got := w.As(role).Do("GET", "/api/panel/user-groups", ""); got.Status != want {
			t.Errorf("GET /api/panel/user-groups as %s: %d %s, want %d", role, got.Status, got.Body, want)
		}
	}
	if got := w.As("operator").Do("GET", "/api/users", ""); got.Status != 403 {
		t.Errorf("GET /api/users as operator: %d %s, want 403", got.Status, got.Body)
	}
}
