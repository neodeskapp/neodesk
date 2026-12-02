package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// fakeFleetScope is the console's answer for three accounts: alice sees
// PEERAAA1 only, bob every device, and every other name is no account.
func fakeFleetScope(asked *[]string) FleetScope {
	return func(_ context.Context, account string) (func(string) bool, error) {
		*asked = append(*asked, account)
		switch account {
		case "alice":
			return func(id string) bool { return id == "PEERAAA1" }, nil
		case "bob":
			return nil, nil
		case "dave":
			return nil, ErrFleetAccountDisabled
		case "erin":
			return nil, ErrFleetAccountNoFleet
		}
		return nil, ErrFleetAccountGone
	}
}

// A scheduled task whose tag takes in a device outside its account's
// device scope runs only on the others; the device outside gets a
// skipped run that says why. The account is the one that changed the
// task last, else its creator (#382).
func TestFleetScheduleKeepsToTheAccountsScope(t *testing.T) {
	srv, database := fleetServer(t)
	for _, device := range []string{"PEERAAA1", "PEERBBB2"} {
		if err := database.UpdatePeerTags(device, "lab"); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	srv.SetFleetScope(fakeFleetScope(&asked))

	status, out := createTask(t, srv, map[string]any{"name": "Nightly", "type": "script", "script": "id", "targets": "tag:lab",
		"schedule_type": "cron", "schedule_value": "* * * * *", "created_by": "alice"})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, out)
	}
	taskID := int64(out["id"].(float64))
	due := func() time.Time {
		t.Helper()
		task, err := database.Fleet().GetFleetTask(taskID)
		if err != nil {
			t.Fatal(err)
		}
		next, err := time.Parse(time.RFC3339, task.NextRun)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	srv.fleetTick(due())
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) != 1 {
		t.Errorf("alice's device got %d commands, want 1", len(got))
	}
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 0 {
		t.Errorf("the device outside alice's scope got %d commands", len(got))
	}
	runs, _ := database.Fleet().ListFleetRuns(taskID, 0)
	var skipped *db.FleetRun
	for _, run := range runs {
		if run.DeviceID == "PEERBBB2" {
			skipped = run
		}
	}
	if skipped == nil || skipped.Status != db.FleetRunSkipped || !strings.Contains(skipped.Output, `outside the device scope of "alice"`) {
		t.Errorf("the run does not say the device was left out: %+v", skipped)
	}
	// The device in the scope succeeds; the run still did not reach all
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) == 1 {
		deviceAnswers(t, srv, "PEERAAA1", map[string]any{"id": got[0].ID, "status": "ok", "result": map[string]any{"exit_code": 0}})
	}
	if task, _ := database.Fleet().GetFleetTask(taskID); task.Status != db.FleetRunFailed {
		t.Errorf("a run that left a device out is %q, want failed", task.Status)
	}
	if len(asked) == 0 || asked[len(asked)-1] != "alice" {
		t.Errorf("the scope was asked for %v, want alice", asked)
	}

	// bob changes it: from now on it runs within bob's scope
	bob := Identity{Username: consoleBridge.Username, Role: auth.RoleAdmin, Actor: "bob"}
	if status, text := callAs(t, srv, bob, http.MethodPut, "/api/fleet/tasks/"+strconv.FormatInt(taskID, 10), `{"name":"Nightly, bob"}`); status != http.StatusOK {
		t.Fatalf("change: %d %s", status, text)
	}
	srv.fleetTick(due())
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 1 {
		t.Errorf("after bob's change the device got %d commands, want 1", len(got))
	}

	// An account that no longer exists reaches nothing
	carol := Identity{Username: consoleBridge.Username, Role: auth.RoleAdmin, Actor: "carol"}
	if status, text := callAs(t, srv, carol, http.MethodPut, "/api/fleet/tasks/"+strconv.FormatInt(taskID, 10), `{"name":"Nightly, carol"}`); status != http.StatusOK {
		t.Fatalf("change: %d %s", status, text)
	}
	srv.fleetTick(due())
	runs, _ = database.Fleet().ListFleetRuns(taskID, 0)
	if len(runs) != 2 {
		t.Fatalf("carol's run: %+v", runs)
	}
	for _, run := range runs {
		if run.Status != db.FleetRunSkipped || !strings.Contains(run.Output, `the account "carol" it runs for no longer exists`) {
			t.Errorf("a run of an account that is gone: %+v", run)
		}
	}
	for _, device := range []string{"PEERAAA1", "PEERBBB2"} {
		if got := commandsNamed(t, database, device, fleetRunCommand); len(got) != 1 {
			t.Errorf("%s got %d commands, want still 1", device, len(got))
		}
	}
}

// A workflow's schedule keeps to the device scope of its account too, and
// its output names the devices it left out.
func TestFleetWorkflowScheduleKeepsToTheAccountsScope(t *testing.T) {
	srv, database := fleetServer(t)
	for _, device := range []string{"PEERAAA1", "PEERBBB2"} {
		if err := database.UpdatePeerTags(device, "lab"); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	srv.SetFleetScope(fakeFleetScope(&asked))
	wf := `{"name":"Nightly","created_by":"alice","nodes":[
		{"id":"n1","type":"trigger_schedule","config":{"targets":"tag:lab","cron":"* * * * *"}},
		{"id":"n2","type":"action_script","config":{"script":"hostname","shell":"bash"}}
	],"connections":[{"id":"c1","from":"n1","to":"n2"}]}`
	status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/workflows", wf)
	if status != http.StatusCreated {
		t.Fatalf("save: %d %s", status, text)
	}
	id := strconv.FormatInt(int64(decode(t, text)["id"].(float64)), 10)
	now := time.Now()
	srv.runScheduledWorkflows(now)
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) != 1 {
		t.Errorf("alice's device got %d commands, want 1", len(got))
	}
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 0 {
		t.Errorf("the device outside alice's scope got %d commands", len(got))
	}
	_, text = asConsole(t, srv, http.MethodGet, "/api/fleet/workflows/"+id+"/history", "")
	var history struct {
		History []struct {
			Output    string `json:"output"`
			StartedBy string `json:"started_by"`
		} `json:"history"`
	}
	if err := json.Unmarshal([]byte(text), &history); err != nil || len(history.History) != 1 {
		t.Fatalf("history: %s", text)
	}
	if run := history.History[0]; !strings.Contains(run.Output, `Left out, outside the device scope of "alice": PEERBBB2`) || run.StartedBy != "schedule:alice" {
		t.Errorf("the run does not say what it left out: %+v", run)
	}

	// bob changes it: the next minute's run reaches both devices
	bob := Identity{Username: consoleBridge.Username, Role: auth.RoleAdmin, Actor: "bob"}
	if status, text := callAs(t, srv, bob, http.MethodPut, "/api/fleet/workflows/"+id, `{"name":"Nightly, bob"}`); status != http.StatusOK {
		t.Fatalf("change: %d %s", status, text)
	}
	srv.runScheduledWorkflows(now.Add(time.Minute))
	if got := commandsNamed(t, database, "PEERBBB2", fleetRunCommand); len(got) != 1 {
		t.Errorf("after bob's change the device got %d commands, want 1", len(got))
	}
}

// Until the console gives its scopes, the scheduler runs nothing
// scheduled; a due task runs in the first round after.
func TestFleetSchedulerWaitsForTheConsole(t *testing.T) {
	srv, database := fleetServer(t)
	srv.HoldFleetSchedules()
	status, out := createTask(t, srv, map[string]any{"name": "Every minute", "type": "update", "targets": "PEERAAA1",
		"schedule_type": "cron", "schedule_value": "* * * * *", "created_by": "alice"})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, out)
	}
	task, _ := database.Fleet().GetFleetTask(int64(out["id"].(float64)))
	next, _ := time.Parse(time.RFC3339, task.NextRun)
	srv.fleetTick(next)
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) != 0 {
		t.Fatalf("before the console's scopes the round queued %d commands", len(got))
	}
	var asked []string
	srv.SetFleetScope(fakeFleetScope(&asked))
	srv.fleetTick(next)
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) != 1 {
		t.Errorf("with the scopes the round queued %d commands, want 1", len(got))
	}
}

// A disabled account, and one that may no longer manage devices, reach
// no device: the task's runs and the workflow's history say why (#522).
func TestFleetScheduleStopsForAnAccountWithoutFleet(t *testing.T) {
	srv, database := fleetServer(t)
	var asked []string
	srv.SetFleetScope(fakeFleetScope(&asked))
	for account, why := range map[string]string{
		"dave": `the account "dave" it runs for is disabled`,
		"erin": `the account "erin" it runs for may no longer manage devices`,
	} {
		status, out := createTask(t, srv, map[string]any{"name": "Nightly " + account, "type": "script", "script": "id", "targets": "PEERAAA1",
			"schedule_type": "cron", "schedule_value": "* * * * *", "created_by": account})
		if status != http.StatusCreated {
			t.Fatalf("create: %d %v", status, out)
		}
		taskID := int64(out["id"].(float64))
		task, _ := database.Fleet().GetFleetTask(taskID)
		next, _ := time.Parse(time.RFC3339, task.NextRun)
		srv.runDueFleetTasks(next)
		runs, _ := database.Fleet().ListFleetRuns(taskID, 0)
		if len(runs) != 1 || runs[0].Status != db.FleetRunSkipped || !strings.Contains(runs[0].Output, why) {
			t.Errorf("%s's task: %+v, want a skipped run saying %q", account, runs, why)
		}

		wf := `{"name":"Nightly ` + account + `","created_by":"` + account + `","nodes":[
			{"id":"n1","type":"trigger_schedule","config":{"targets":"PEERAAA1","cron":"* * * * *"}},
			{"id":"n2","type":"action_script","config":{"script":"hostname","shell":"bash"}}
		],"connections":[{"id":"c1","from":"n1","to":"n2"}]}`
		status, text := asConsole(t, srv, http.MethodPost, "/api/fleet/workflows", wf)
		if status != http.StatusCreated {
			t.Fatalf("save: %d %s", status, text)
		}
		id := strconv.FormatInt(int64(decode(t, text)["id"].(float64)), 10)
		srv.runScheduledWorkflows(time.Now())
		_, text = asConsole(t, srv, http.MethodGet, "/api/fleet/workflows/"+id+"/history", "")
		if !strings.Contains(text, "Left out, "+strings.ReplaceAll(why, `"`, `\"`)) {
			t.Errorf("%s's workflow history: %s", account, text)
		}
	}
	if got := commandsNamed(t, database, "PEERAAA1", fleetRunCommand); len(got) != 0 {
		t.Errorf("the device got %d commands from accounts without Fleet", len(got))
	}
}
