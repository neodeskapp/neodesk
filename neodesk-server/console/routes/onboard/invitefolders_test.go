package onboard_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// An account with Approve devices sees, opens and revokes only the open
// invites it could make itself: none into a folder closed to it. The
// admin, whose scope is the whole server, still has them all.
func TestInvitesKeepToTheAccountsFolders(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		w := newWorld(t, db)
		if err := w.gdb.SetRolePermission("operator", "enrollment.approve", true); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		for _, stmt := range []string{
			"INSERT INTO folders (id, name) VALUES (1, 'Closed'), (2, 'Open')",
			// Folder 1 is open to the admin (user 1) alone
			"INSERT INTO device_groups (guid, name, note, team_id, source_type, tag_filter) VALUES ('folder_1', 'Closed', 'NeoDesk folder access scope', '', 'manual', '')",
			"INSERT INTO device_group_user_access (device_group_id, user_id) SELECT id, 1 FROM device_groups WHERE guid = 'folder_1'",
		} {
			if _, err := db.Exec(ctx, stmt); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
		admin, operator := w.browser("admin"), w.browser("operator")
		create := func(body string) string {
			t.Helper()
			res := admin.do(http.MethodPost, "/api/onboard/invites", body)
			var out struct {
				Invite struct{ ID string } `json:"invite"`
			}
			if res.status != http.StatusCreated || json.Unmarshal([]byte(res.body), &out) != nil || out.Invite.ID == "" {
				t.Fatalf("create %s: %d %s", body, res.status, res.body)
			}
			return out.Invite.ID
		}
		closed := create(`{"name":"Closed invite","folder_id":1}`)
		open := create(`{"name":"Open invite","folder_id":2}`)
		none := create(`{"name":"No folder"}`)
		if res := operator.do(http.MethodPost, "/api/onboard/invites", `{"folder_id":1}`); res.status != http.StatusForbidden {
			t.Fatalf("the operator made an invite into the closed folder: %d %s", res.status, res.body)
		}

		ids := func(a *browser) map[string]bool {
			t.Helper()
			res := a.do(http.MethodGet, "/api/onboard/invites", "")
			var out struct {
				Invites []struct{ ID string } `json:"invites"`
			}
			if res.status != http.StatusOK || json.Unmarshal([]byte(res.body), &out) != nil {
				t.Fatalf("list: %d %s", res.status, res.body)
			}
			got := map[string]bool{}
			for _, inv := range out.Invites {
				got[inv.ID] = true
			}
			return got
		}
		if got := ids(operator); got[closed] || !got[open] || !got[none] || len(got) != 2 {
			t.Errorf("the operator's list: %v, want %s and %s", got, open, none)
		}
		if got := ids(admin); len(got) != 3 {
			t.Errorf("the admin's list: %v, want all three", got)
		}
		if res := operator.do(http.MethodGet, "/api/onboard/invites/"+closed, ""); res.status != http.StatusNotFound {
			t.Errorf("the operator opened the closed invite: %d %s", res.status, res.body)
		}
		if res := operator.do(http.MethodDelete, "/api/onboard/invites/"+closed, ""); res.status != http.StatusNotFound {
			t.Errorf("the operator revoked the closed invite: %d %s", res.status, res.body)
		}
		if got := ids(admin); !got[closed] {
			t.Errorf("the closed invite is gone after the operator's refused revoke: %v", got)
		}
		for _, id := range []string{open, none} {
			if res := operator.do(http.MethodGet, "/api/onboard/invites/"+id, ""); res.status != http.StatusOK {
				t.Errorf("the operator's invite %s: %d %s", id, res.status, res.body)
			}
			if res := operator.do(http.MethodDelete, "/api/onboard/invites/"+id, ""); res.status != http.StatusOK {
				t.Errorf("the operator's revoke of %s: %d %s", id, res.status, res.body)
			}
		}
		if res := admin.do(http.MethodDelete, "/api/onboard/invites/"+closed, ""); res.status != http.StatusOK {
			t.Errorf("the admin's revoke of the closed invite: %d %s", res.status, res.body)
		}
	})
}
