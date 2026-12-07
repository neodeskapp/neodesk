package devices_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// The console's own agent tools and the telemetry tools that read files
// refuse a device whose new sessions are blocked; viewing services and
// ending a process stay open. On SQLite and PostgreSQL.
func TestBlockedDeviceRefusesTheConsolesTools(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, sdb *store.DB) {
		w, gdb := signinWorld(t, sdb, nil)
		admin := w.As("admin")
		if err := gdb.Response().SaveResponseState(&db.ResponseState{DeviceID: "SIGNC1", Revision: 1, Blocked: true}, 0); err != nil {
			t.Fatal(err)
		}
		for _, call := range []struct{ path, body string }{
			{"/api/devices/SIGNC1/screenshot", "{}"},
			{"/api/devices/SIGNC1/telemetry/command", `{"command":"files.browse","args":{"path":"/"}}`},
		} {
			if got := admin.Do(http.MethodPost, call.path, call.body); got.Status != http.StatusConflict || !strings.Contains(got.Body, "sessions_blocked") {
				t.Fatalf("%s to a blocked device: %d %s", call.path, got.Status, got.Body)
			}
		}
		if got := admin.Do(http.MethodPost, "/api/devices/SIGNC1/telemetry/command", `{"command":"process.terminate","args":{"pid":4}}`); strings.Contains(got.Body, "sessions_blocked") {
			t.Fatalf("ending a process, a repair, was refused: %d %s", got.Status, got.Body)
		}
	})
}
