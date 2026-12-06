package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// fakeWazuhJobs is the Wazuh service as the fleet sees it.
type fakeWazuhJobs struct {
	mu       sync.Mutex
	key      string
	runID    int64
	answered []WazuhAgentRun
}

func (f *fakeWazuhJobs) Enrolment(deviceID string, runID int64, job json.RawMessage) json.RawMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	if runID != f.runID || f.key == "" {
		return nil
	}
	raw, _ := json.Marshal(map[string]string{"agent_id": "017", "agent_name": "host-" + deviceID, "key": f.key})
	return raw
}

func (f *fakeWazuhJobs) RunAnswered(deviceID string, run WazuhAgentRun) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answered = append(f.answered, run)
}

const wazuhTestJob = `{"v":1,"action":"ensure","connection":"c1","manager":{"address":"wazuh.example.com","port":1514,"version":"4.14.11"},` +
	`"packages":[{"os":"linux","arch":"x86_64","format":"deb","version":"4.14.11","url":"https://packages.wazuh.com/4.x/a.deb","sha512":"` +
	`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],` +
	`"labels":{"neodesk.device_id":"x"},"audit_file":true}`

// The key of a wazuh_agent task reaches the device only inside the sealed
// answer: the command the database keeps holds none, and every answer of
// the device reaches the Wazuh service.
func TestWazuhAgentTaskCarriesItsKeyOnlyInTheSealedAnswer(t *testing.T) {
	srv, deviceID, deviceUUID, devicePriv, responsePub, responsePriv := newConnectionModeFixture(t)
	if err := srv.db.CreateOrganization(&db.Organization{ID: "org-w", Name: "W", Slug: "w", CreatedAt: httpx.TimeOf(time.Now().UTC())}); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.AssignDeviceToOrg(&db.OrgDevice{OrgID: "org-w", DeviceID: deviceID}); err != nil {
		t.Fatal(err)
	}
	jobs := &fakeWazuhJobs{key: strings.Repeat("5e", 32)}
	srv.SetWazuhAgentJobs(jobs)

	payload := desktopIdentity(deviceID, deviceUUID, "")
	payload["capabilities"] = []string{WazuhAgentCapability}
	resp := postHeartbeat(t, srv, deviceID, deviceUUID, sealClientHeartbeat(t, srv, deviceID, devicePriv, 1, payload, responsePub))
	_ = openSealedHeartbeat(t, srv, resp, responsePriv)
	if !srv.DeviceCapable(deviceID, WazuhAgentCapability) {
		t.Fatal("the verified identity doesn't list the capability")
	}

	taskID, runID, err := srv.QueueWazuhAgentTask("", "org-w", deviceID, "Install the Wazuh agent", json.RawMessage(wazuhTestJob))
	if err != nil || taskID == 0 || runID == 0 {
		t.Fatalf("queue: task %d run %d: %v", taskID, runID, err)
	}
	jobs.mu.Lock()
	jobs.runID = runID
	jobs.mu.Unlock()

	stored := commandsNamed(t, srv.db, deviceID, fleetRunCommand)
	if len(stored) != 1 {
		t.Fatalf("%d fleet.run commands, want 1", len(stored))
	}
	if strings.Contains(stored[0].Args, jobs.key) || strings.Contains(stored[0].Args, "enrolment") {
		t.Fatalf("the stored command holds the enrolment: %s", stored[0].Args)
	}
	if !strings.Contains(stored[0].Args, `"type":"wazuh_agent"`) || strings.Contains(stored[0].Args, `"script"`) {
		t.Fatalf("stored args %s", stored[0].Args)
	}
	if exp := stored[0].ExpiresAt.Std(); exp == nil || time.Until(*exp) > WazuhAgentWait+time.Hour {
		t.Errorf("the command waits until %v, longer than the enrolment is kept", exp)
	}

	resp = postHeartbeat(t, srv, deviceID, deviceUUID, sealClientHeartbeat(t, srv, deviceID, devicePriv, 2, payload, responsePub))
	if raw, _ := json.Marshal(resp); strings.Contains(string(raw), jobs.key) {
		t.Fatal("the key is readable in the answer without opening it")
	}
	sealed := openSealedHeartbeat(t, srv, resp, responsePriv)
	commands, _ := sealed["telemetry_commands"].([]any)
	var job map[string]any
	for _, c := range commands {
		cmd := c.(map[string]any)
		if cmd["command"] == fleetRunCommand {
			args := cmd["args"].(map[string]any)
			job, _ = args["wazuh_agent"].(map[string]any)
		}
	}
	if job == nil {
		t.Fatalf("no wazuh_agent job in %v", sealed["telemetry_commands"])
	}
	enrolment, _ := job["enrolment"].(map[string]any)
	if enrolment["key"] != jobs.key || enrolment["agent_id"] != "017" || job["action"] != "ensure" {
		t.Fatalf("job %v", job)
	}
	// The stored command still holds no key
	if after := commandsNamed(t, srv.db, deviceID, fleetRunCommand); len(after) == 1 && strings.Contains(after[0].Args, jobs.key) {
		t.Fatal("building the answer wrote the key into the stored command")
	}

	commandID := stored[0].ID
	deviceAnswers(t, srv, deviceID, map[string]any{"id": commandID, "status": "running", "result": map[string]any{"run_id": runID}})
	deviceAnswers(t, srv, deviceID, map[string]any{"id": commandID, "status": "ok", "result": map[string]any{
		"run_id": runID, "output": "connected", "changes": []string{"installed"}, "wazuh_agent": map[string]any{"agent_id": "017"}}})
	jobs.mu.Lock()
	answered := append([]WazuhAgentRun(nil), jobs.answered...)
	jobs.mu.Unlock()
	if len(answered) != 2 || answered[0].Answer != "running" || answered[1].Status != db.FleetRunSuccess ||
		answered[1].RunID != runID || !strings.Contains(string(answered[1].Result), `"agent_id":"017"`) {
		t.Fatalf("answers %+v", answered)
	}
}

// People can't change, run again or retry a wazuh_agent task through the
// fleet's routes, nor make one.
func TestWazuhAgentTasksAreTheWazuhServicesOnly(t *testing.T) {
	srv, _ := fleetServer(t)
	status, out := createTask(t, srv, map[string]any{"name": "w", "type": FleetTypeWazuhAgent, "targets": "PEERAAA1", "script": wazuhTestJob})
	if status != http.StatusBadRequest || !strings.Contains(out["error"].(string), "Wazuh agent action") {
		t.Fatalf("create: %d %v", status, out)
	}
	taskID, _, err := srv.QueueWazuhAgentTask("", "org-a", "PEERAAA1", "Install the Wazuh agent", json.RawMessage(wazuhTestJob))
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/fleet/tasks/" + strconv.FormatInt(taskID, 10)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, path + "/run", ""},
		{http.MethodPost, path + "/retry", ""},
	} {
		if status, text := asConsole(t, srv, c.method, c.path, c.body); status != http.StatusConflict || !strings.Contains(text, "wazuh_agent_task") {
			t.Errorf("%s %s: %d %s", c.method, c.path, status, text)
		}
	}
	if status, text := asConsole(t, srv, http.MethodPut, path, `{"name":"renamed"}`); status != http.StatusBadRequest || !strings.Contains(text, "Wazuh agent action") {
		t.Errorf("update: %d %s", status, text)
	}
	if status, _ := asConsole(t, srv, http.MethodGet, path, ""); status != http.StatusOK {
		t.Errorf("get: %d", status)
	}
}
