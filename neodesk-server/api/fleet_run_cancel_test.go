package api

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// Run now starts a scheduled task once, on its devices, and leaves its
// schedule as it was; while that run is open a second one answers 409.
// Cancel closes the open runs as cancelled: the device that has not
// started skips its command, an answer that comes later is not taken,
// and the task shows as cancelled. Without an open run Cancel answers
// 409 (#381).
func TestFleetTaskRunNowAndCancel(t *testing.T) {
	srv, database := fleetServer(t)
	status, out := createTask(t, srv, map[string]any{"name": "Weekly", "type": "script", "script": "id", "targets": "PEERAAA1, PEERBBB2",
		"schedule_type": "cron", "schedule_value": "0 3 * * 0"})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, out)
	}
	id := strconv.FormatInt(int64(out["id"].(float64)), 10)
	taskID := int64(out["id"].(float64))
	before, _ := database.Fleet().GetFleetTask(taskID)

	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/cancel", "{}"); status != http.StatusConflict {
		t.Errorf("cancel before any run: %d %s, want 409", status, text)
	}
	status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/run", "{}")
	if status != http.StatusOK || decode(t, text)["queued"] != float64(2) {
		t.Fatalf("run now: %d %s", status, text)
	}
	a := commandsNamed(t, database, "PEERAAA1", fleetRunCommand)
	b := commandsNamed(t, database, "PEERBBB2", fleetRunCommand)
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("run now queued %d and %d commands, want 1 each", len(a), len(b))
	}
	if after, _ := database.Fleet().GetFleetTask(taskID); after.NextRun != before.NextRun || after.ScheduleValue != "0 3 * * 0" {
		t.Errorf("run now moved the schedule: next run %q, was %q", after.NextRun, before.NextRun)
	}
	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/run", "{}"); status != http.StatusConflict {
		t.Errorf("run now while running: %d %s, want 409", status, text)
	}

	// PEERAAA1 has started it, PEERBBB2 not yet
	deviceAnswers(t, srv, "PEERAAA1", map[string]any{"id": a[0].ID, "status": "running", "result": map[string]any{"started_at": "2026-12-01T10:00:00Z"}})
	status, text = asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/cancel", "{}")
	if status != http.StatusOK || decode(t, text)["cancelled"] != float64(2) || decode(t, text)["status"] != "cancelled" {
		t.Fatalf("cancel: %d %s", status, text)
	}
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 0 {
		t.Errorf("the device that had not started still gets the command: %+v", got)
	}
	deviceAnswers(t, srv, "PEERAAA1", map[string]any{"id": a[0].ID, "status": "ok", "result": map[string]any{"exit_code": 0, "output": "done"}})
	runs, _ := database.Fleet().ListFleetRuns(taskID, 0)
	if len(runs) != 2 {
		t.Fatalf("runs: %+v", runs)
	}
	for _, run := range runs {
		if run.Status != db.FleetRunCancelled || !strings.Contains(run.Output, "Cancelled by") || run.FinishedAt.IsZero() {
			t.Errorf("a cancelled run: %+v", run)
		}
	}
	if task, _ := database.Fleet().GetFleetTask(taskID); task.Status != db.FleetRunCancelled {
		t.Errorf("the task is %q, want cancelled", task.Status)
	}
	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/cancel", "{}"); status != http.StatusConflict {
		t.Errorf("a second cancel: %d %s, want 409", status, text)
	}

	// A new run after the cancelled one goes out again
	if status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/"+id+"/run", "{}"); status != http.StatusOK {
		t.Errorf("run now after cancel: %d %s", status, text)
	}
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 1 {
		t.Errorf("run now after cancel queued %d commands on PEERBBB2, want 1", len(got))
	}
	if status, _ := asConsole(t, srv, http.MethodPost, "/api/fleet/tasks/999/run", "{}"); status != http.StatusNotFound {
		t.Errorf("run now of a task that isn't there: %d", status)
	}
}

// The task status of a cancelled run, next to the others.
func TestFleetTaskStatusCancelled(t *testing.T) {
	for _, c := range []struct {
		counts map[string]int
		want   string
	}{
		{map[string]int{db.FleetRunCancelled: 2}, db.FleetRunCancelled},
		{map[string]int{db.FleetRunCancelled: 1, db.FleetRunSuccess: 1}, db.FleetRunCancelled},
		{map[string]int{db.FleetRunCancelled: 1, db.FleetRunRunning: 1}, db.FleetRunRunning},
	} {
		if got := db.FleetTaskStatus(c.counts); got != c.want {
			t.Errorf("%v: %q, want %q", c.counts, got, c.want)
		}
	}
}
