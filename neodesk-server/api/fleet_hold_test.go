package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A task with hold_alerts keeps the option, and every run of it, whatever
// started it, tells the console to hold the alerts of the devices it
// queued: the run of a task made to run now, Run now, and a scheduled
// run of a repeating task (#618). The types that don't restart or change
// a device keep no hold, and a task without the option tells nothing.
func TestEveryRunOfAHoldingTaskHoldsItsDevices(t *testing.T) {
	srv, database := fleetServer(t)
	var holds []FleetHold
	srv.SetFleetHolds(func(h FleetHold) { holds = append(holds, h) })
	take := func() []FleetHold { got := holds; holds = nil; return got }
	want := func(what string, got []FleetHold, id int64, grace int) {
		t.Helper()
		if len(got) != 1 || got[0].TaskID != id || got[0].GraceMin != grace || got[0].Name == "" ||
			!slices.Equal(got[0].Devices, []string{"PEERAAA1", "PEERBBB2"}) {
			t.Errorf("%s: holds %+v, want one for task %d on PEERAAA1 and PEERBBB2 with grace %d", what, got, id, grace)
		}
	}
	cancel := func(id string) {
		t.Helper()
		if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/cancel", "{}"); status != http.StatusOK {
			t.Fatalf("cancel: %d %s", status, text)
		}
	}

	status, out := createTask(t, srv, map[string]any{"name": "Nightly restart", "type": "restart", "targets": "PEERAAA1, PEERBBB2",
		"schedule_type": "cron", "schedule_value": "0 3 * * *", "hold_alerts": true, "hold_grace_minutes": 30})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, out)
	}
	taskID := int64(out["id"].(float64))
	id := strconv.FormatInt(taskID, 10)
	if got := take(); len(got) != 0 {
		t.Errorf("a repeating task held alerts before it ran: %+v", got)
	}
	if task, _ := database.Fleet().GetFleetTask(taskID); !task.HoldAlerts || task.HoldGraceMin == nil || *task.HoldGraceMin != 30 {
		t.Fatalf("stored task: %+v", task)
	}
	if status, text := asConsole(t, srv, http.MethodGet, "/api/fleet/tasks/"+id, ""); status != http.StatusOK ||
		!strings.Contains(text, `"hold_alerts":true`) || !strings.Contains(text, `"hold_grace_minutes":30`) {
		t.Errorf("read: %d %s", status, text)
	}

	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/run", "{}"); status != http.StatusOK {
		t.Fatalf("run now: %d %s", status, text)
	}
	want("Run now", take(), taskID, 30)
	cancel(id)

	srv.runDueFleetTasks(time.Now().Add(48 * time.Hour))
	want("a scheduled run", take(), taskID, 30)
	cancel(id)

	// Changing the task keeps the option unless the change names it
	if status, text := asConsole(t, srv, http.MethodPut, "/api/fleet/tasks/"+id, `{"name":"Nightly restart 2"}`); status != http.StatusOK {
		t.Fatalf("rename: %d %s", status, text)
	}
	if task, _ := database.Fleet().GetFleetTask(taskID); !task.HoldAlerts || *task.HoldGraceMin != 30 {
		t.Errorf("after a rename: %+v", task)
	}
	if status, text := asConsole(t, srv, http.MethodPut, "/api/fleet/tasks/"+id, `{"hold_alerts":false}`); status != http.StatusOK {
		t.Fatalf("turn off: %d %s", status, text)
	}
	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/run", "{}"); status != http.StatusOK {
		t.Fatalf("run now without the option: %d %s", status, text)
	}
	if got := take(); len(got) != 0 {
		t.Errorf("a task without the option held alerts: %+v", got)
	}

	// A task made to run now holds them with the console's grace time
	status, out = createTask(t, srv, map[string]any{"name": "Patch", "type": "update", "script": "https://example.com/u.msi",
		"targets": "PEERAAA1, PEERBBB2", "hold_alerts": true})
	if status != http.StatusCreated {
		t.Fatalf("create now: %d %v", status, out)
	}
	want("a task made to run now", take(), int64(out["id"].(float64)), -1)

	// A file copy changes nothing that raises alerts: no hold is kept
	status, out = createTask(t, srv, map[string]any{"name": "Copy", "type": "file_deploy", "script": `{"url":"https://example.com/a.txt","path":"/tmp/a.txt"}`,
		"targets": "PEERAAA1, PEERBBB2", "hold_alerts": true})
	if status != http.StatusCreated {
		t.Fatalf("create copy: %d %v", status, out)
	}
	if got := take(); len(got) != 0 {
		t.Errorf("a file copy held alerts: %+v", got)
	}
	if task, _ := database.Fleet().GetFleetTask(int64(out["id"].(float64))); task.HoldAlerts {
		t.Errorf("a file copy kept the option: %+v", task)
	}

	if status, out := createTask(t, srv, map[string]any{"name": "Long", "type": "restart", "targets": "PEERAAA1",
		"hold_alerts": true, "hold_grace_minutes": 2000}); status != http.StatusBadRequest {
		t.Errorf("a grace time over a day: %d %v", status, out)
	}
}

// TestFleetTaskRefusesRenamedFields: a task that sends its time limit or
// its grace time under the old names is refused with a message that names
// the new one, instead of getting the defaults.
func TestFleetTaskRefusesRenamedFields(t *testing.T) {
	srv, _ := fleetServer(t)
	for old, now := range map[string]string{"timeout": "timeout_seconds", "hold_grace_min": "hold_grace_minutes"} {
		status, out := createTask(t, srv, map[string]any{"name": "Old names", "type": "restart", "targets": "PEERAAA1", "hold_alerts": true, old: 30})
		if msg, _ := out["error"].(string); status != http.StatusBadRequest || !strings.Contains(msg, now) {
			t.Errorf("%s: %d %v, want 400 naming %s", old, status, out, now)
		}
	}
}
