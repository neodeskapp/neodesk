package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/serverzone"
)

// auckland makes Pacific/Auckland the server's time zone for the test.
// 11:30 UTC on 14 March 2026 is 00:30 on 15 March there (NZDT, +13).
func auckland(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Pacific/Auckland")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverzone.Swap(loc))
	return loc
}

// A workflow's delayed task says when it starts with the date, the time
// and the name of the server's time zone.
func TestFleetDelayedTaskNamesItsStartInTheServerZone(t *testing.T) {
	srv, _ := fleetServer(t)
	auckland(t)
	srv.now = func() time.Time { return time.Date(2026, 3, 14, 11, 29, 30, 0, time.UTC) }
	status, body := asConsole(t, srv, http.MethodPost, "/api/fleet/workflows/draft/execute", `{"dry_run":false,
		"nodes":[{"id":"n1","type":"trigger_manual","config":{"targets":"PEERAAA1"}},
			{"id":"n2","type":"transform_delay","config":{"seconds":"60"}},
			{"id":"n3","type":"action_script","config":{"script":"hostname","shell":"bash"}}],
		"connections":[{"from":"n1","to":"n2"},{"from":"n2","to":"n3"}]}`)
	if status != http.StatusOK {
		t.Fatalf("execute: %d %s", status, body)
	}
	if want := "starts at 15 Mar 2026, 00:30:30 Pacific/Auckland."; !strings.Contains(body, want) {
		t.Errorf("output %s\nwant it to say %q", body, want)
	}
}
