package registration_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// scopedHelpAPI is an API server with devices A and C and a help request
// for each: 1 about A, 2 about C.
func scopedHelpAPI() *routetest.API {
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		switch c.Method + " " + c.Target {
		case "GET /api/peers", "GET /api/peers?include_deleted=true":
			return routetest.Reply{Status: 200, Body: `{"peers":[{"id":"A","hostname":"a"},{"id":"C","hostname":"c"}]}`}
		case "GET /api/help/requests?limit=200":
			return routetest.Reply{Status: 200, Body: `{"requests":[` +
				`{"id":1,"device_id":"A","hostname":"a","message":"printer of A","status":"pending","created_at":"2026-11-08T10:00:00Z"},` +
				`{"id":2,"device_id":"C","hostname":"c","message":"secret of C","status":"pending","created_at":"2026-11-08T10:01:00Z"}]}`}
		case "GET /api/help/requests/1":
			return routetest.Reply{Status: 200, Body: `{"id":1,"device_id":"A","status":"pending"}`}
		case "GET /api/help/requests/2":
			return routetest.Reply{Status: 200, Body: `{"id":2,"device_id":"C","status":"pending"}`}
		case "POST /api/help/requests/1/acknowledge", "POST /api/help/requests/1/resolve":
			return routetest.Reply{Status: 200, Body: `{"id":1}`}
		case "POST /api/help/requests/2/acknowledge", "POST /api/help/requests/2/resolve":
			return routetest.Reply{Status: 200, Body: `{"id":2}`}
		}
		return routetest.Reply{Status: 404, Body: `{"error":"not found"}`}
	}
	return api
}

// TestHelpRequestsKeepToTheScope: an operator whose device scope lacks C
// (C is in a group only the viewer may see) neither lists, accepts nor
// resolves the help request of C, and its bell leaves it out; the viewer
// and the admin see both. An account without chat.support (guest link
// issuer) gets no help requests in its bell at all.
func TestHelpRequestsKeepToTheScope(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		api := scopedHelpAPI()
		w := routetest.New(t, routetest.Options{DB: db, API: api})
		for _, q := range []string{
			`INSERT INTO device_groups (guid, name, note, team_id, source_type, tag_filter) VALUES ('g-viewer', 'Viewer only', '', '', 'manual', '')`,
			`INSERT INTO device_group_user_access (device_group_id, user_id) SELECT id, 6 FROM device_groups WHERE guid = 'g-viewer'`,
			`INSERT INTO device_group_members (device_group_id, peer_id) SELECT id, 'C' FROM device_groups WHERE guid = 'g-viewer'`,
		} {
			if _, err := db.Exec(context.Background(), q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}

		operator := w.As("operator")
		for _, path := range []string{"/api/help/requests", "/api/nd/notifications"} {
			got := operator.Do(http.MethodGet, path, "")
			if got.Status != http.StatusOK || strings.Contains(got.Body, "secret of C") || !strings.Contains(got.Body, "printer of A") {
				t.Errorf("GET %s as operator: %d %s", path, got.Status, got.Body)
			}
		}
		for _, action := range []string{"accept", "resolve"} {
			if got := operator.Do(http.MethodPost, "/api/help/requests/2/"+action, "{}"); got.Status != http.StatusNotFound {
				t.Errorf("%s the request of C as operator: %d %s, want 404", action, got.Status, got.Body)
			}
		}
		for _, call := range api.Calls() {
			if strings.HasPrefix(call, "POST /api/help/requests/2/") {
				t.Errorf("the API server was asked to change the request of C: %s", call)
			}
		}
		if got := operator.Do(http.MethodPost, "/api/help/requests/1/accept", "{}"); got.Status != http.StatusOK {
			t.Errorf("accept the request of A as operator: %d %s", got.Status, got.Body)
		}

		for _, role := range []string{"viewer", "admin"} {
			for _, path := range []string{"/api/help/requests", "/api/nd/notifications"} {
				got := w.As(role).Do(http.MethodGet, path, "")
				if got.Status != http.StatusOK || !strings.Contains(got.Body, "secret of C") || !strings.Contains(got.Body, "printer of A") {
					t.Errorf("GET %s as %s: %d %s", path, role, got.Status, got.Body)
				}
			}
		}
		if got := w.As("viewer").Do(http.MethodPost, "/api/help/requests/2/resolve", "{}"); got.Status != http.StatusOK {
			t.Errorf("resolve the request of C as viewer: %d %s", got.Status, got.Body)
		}

		if got := w.As("guest_issuer").Do(http.MethodGet, "/api/nd/notifications", ""); got.Status != http.StatusOK || strings.Contains(got.Body, "printer of A") || strings.Contains(got.Body, "secret of C") {
			t.Errorf("the bell of a guest link issuer: %d %s", got.Status, got.Body)
		}
	})
}
