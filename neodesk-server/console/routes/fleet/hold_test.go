package fleet_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/replay"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// fleetAPI creates every task as task 42 for D1 and D2 and remembers the
// body it got; any targets resolve to D1 and D2.
type fleetAPI struct{ got map[string]any }

func (a *fleetAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost && r.URL.Path == "/api/fleet/tasks" {
		raw, _ := io.ReadAll(r.Body)
		a.got = map[string]any{}
		_ = json.Unmarshal(raw, &a.got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":true,"id":42,"devices":["D1","D2"],"queued":2,"skipped":[],"task":{"id":42}}`))
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/fleet/targets/resolve" {
		_, _ = w.Write([]byte(`{"success":true,"devices":["D1","D2"]}`))
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/fleet/tasks/42" {
		_, _ = w.Write([]byte(`{"success":true,"task":{"id":42},"runs":[{"device_id":"D1","status":"pending"},{"device_id":"D2","status":"success"}]}`))
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"not found"}`))
}

// A fleet task with "Hold alerts for these devices while the task runs"
// opens a maintenance window for its devices that ends with the task; the
// API server never sees the option. Other task types, and tasks without
// the option, open none.
func TestAFleetTaskCanHoldTheAlertsOfItsDevices(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		api := &fleetAPI{}
		w := replay.NewWorldWithAPI(t, db, nil, nil, api)
		create := func(body string) replay.Answer {
			return w.Do(replay.Request{Role: "admin", Method: "POST", Path: "/api/panel/fleet/tasks", Body: replay.Text(body)})
		}
		got := create(`{"name":"Patch","type":"update","targets":"D1, D2","schedule_type":"immediate","hold_alerts":true}`)
		if got.Status != 201 || !strings.Contains(got.Body, `"maintenance_window":{`) {
			t.Fatalf("with the option: %d %s", got.Status, got.Body)
		}
		if _, sent := api.got["hold_alerts"]; sent {
			t.Errorf("the API server got hold_alerts: %v", api.got)
		}
		rows := w.Rows("SELECT name, scope, source, fleet_task_id, end_ms, grace_min FROM maintenance_windows", nil)
		if !strings.Contains(rows, `"name":"Fleet task Patch"`) || !strings.Contains(rows, `"source":"fleet_task","fleet_task_id":"42","end_ms":0,"grace_min":15`) {
			t.Errorf("windows %s", rows)
		}
		for _, body := range []string{
			`{"name":"Copy","type":"file_deploy","targets":"D1","hold_alerts":true}`,
			`{"name":"Script","type":"script","targets":"D1"}`,
		} {
			if got := create(body); got.Status != 201 || strings.Contains(got.Body, "maintenance_window") {
				t.Errorf("%s: %d %s", body, got.Status, got.Body)
			}
		}
		if n := w.Rows("SELECT COUNT(*) AS n FROM maintenance_windows", nil); !strings.Contains(n, `"n":1`) {
			t.Errorf("windows after the others: %s", n)
		}

		// A task name near the limit of 120 characters still makes a window
		// name within it, so the window can be changed later
		long := strings.Repeat("N", 115)
		got = create(`{"name":"` + long + `","type":"restart","targets":"D1","hold_alerts":true}`)
		if got.Status != 201 {
			t.Fatalf("a long name: %d %s", got.Status, got.Body)
		}
		var out struct {
			Window struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"maintenance_window"`
		}
		if err := json.Unmarshal([]byte(got.Body), &out); err != nil {
			t.Fatal(err)
		}
		if name := out.Window.Name; len([]rune(name)) > 120 || !strings.HasPrefix(name, "Fleet task NNN") || !strings.HasSuffix(name, "…") {
			t.Errorf("window name %q (%d characters), want at most 120 ending in …", name, len([]rune(name)))
		}
		if got := w.Do(replay.Request{Role: "admin", Method: "PATCH", Path: "/api/maintenance/windows/" + out.Window.ID, Body: replay.Text(`{"note":"checked"}`)}); got.Status != 200 {
			t.Errorf("a note on the window of the long name: %d %s", got.Status, got.Body)
		}
	})
}
