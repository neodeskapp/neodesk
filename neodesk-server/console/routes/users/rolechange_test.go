package users_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
)

// TestUserSheetChangesSayWhatChanged: a new role or password saved
// through PATCH /api/users/{id} (the user sheet) writes the actions a role
// given to several accounts and a password reset write, about the
// account, besides "Updated user". The same role again, or no password,
// writes neither.
func TestUserSheetChangesSayWhatChanged(t *testing.T) {
	w, _ := mailWorld(t, true)
	admin := w.As("admin")
	id := makeAccount(t, w, admin, "dora", "dora@example.test")
	adminID := "1"

	if got := admin.Do("PATCH", "/api/users/"+id, `{"role":"operator","password":"New-Pass-1234!"}`); got.Status != http.StatusOK {
		t.Fatalf("patch: %d %s", got.Status, got.Body)
	}
	if got := admin.Do("PATCH", "/api/users/"+id, `{"role":"operator","username":"dora2"}`); got.Status != http.StatusOK {
		t.Fatalf("same role, new name: %d %s", got.Status, got.Body)
	}
	if got := admin.Do("PATCH", "/api/users/"+id, `{"role":"viewer"}`); got.Status != http.StatusOK {
		t.Fatalf("patch back: %d %s", got.Status, got.Body)
	}
	var got []string
	for _, row := range auditRowsAbout(t, w, id) {
		if strings.HasPrefix(row, "user_role_changed|") || strings.HasPrefix(row, "password_reset|") {
			got = append(got, row)
		}
	}
	want := []string{
		"user_role_changed|Changed the role of user dora from viewer to operator|" + adminID,
		"password_reset|Set a new password for user: dora|" + adminID,
		"user_role_changed|Changed the role of user dora2 from operator to viewer|" + adminID,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit about the account:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestOneOrganizationAssignmentIsAudited: adding an account to an
// organization from its Organizations sheet writes the entry the bulk
// assignment writes; one the API server refuses writes none.
func TestOneOrganizationAssignmentIsAudited(t *testing.T) {
	api := routetest.NewAPI()
	w := routetest.New(t, routetest.Options{API: api})
	admin := w.As("admin")
	erin := makeAccount(t, w, admin, "erin", "")
	api.On("GET /api/org/o1", 200, `{"id":"o1","name":"Sales"}`)
	api.On("POST /api/users/"+erin+"/organizations", 201, `{"ok":true}`)
	if got := admin.Do("POST", "/api/users/"+erin+"/organizations", `{"org_id":"o1"}`); got.Status != 201 || got.Body != `{"ok":true}` {
		t.Fatalf("assign: %d %s", got.Status, got.Body)
	}
	api.On("POST /api/users/"+erin+"/organizations", 409, `{"error":"already a member"}`)
	if got := admin.Do("POST", "/api/users/"+erin+"/organizations", `{"org_id":"o1"}`); got.Status != 409 {
		t.Fatalf("assign again: %d %s", got.Status, got.Body)
	}
	var assigned []string
	for _, row := range auditRowsAbout(t, w, erin) {
		if strings.HasPrefix(row, "user_org_assigned|") {
			assigned = append(assigned, row)
		}
	}
	if strings.Join(assigned, "\n") != "user_org_assigned|Added user erin to organization Sales|1" {
		t.Errorf("audit: %q", assigned)
	}
}
