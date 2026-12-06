package wazuh_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// Installing the agent on a device against a real manager (plan part
// C1), up to the task the fleet gets: NeoDesk registers the agent through
// the connection with its own narrow role (made by the setup) under the
// name <host>-<device id>, links it to the device as registered at once,
// names packages with the SHA-512 it read from packages.wazuh.com, keeps
// the key only sealed, hands it out only as the enrolment of the sealed
// answer, and drops it once the device's answer names the agent. The
// agent is deleted in Wazuh at the end (older_than=0s: Wazuh keeps agents
// younger than seven days otherwise). The device itself is the client
// harness's part (neodeskapp/neodesk-client-test).
func TestLiveAgentInstall(t *testing.T) {
	env := liveWazuh(t)
	version, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok {
		t.Fatalf("WAZUH_VERSION %q", env["WAZUH_VERSION"])
	}
	device := "990000011"
	name := "nd-install-01-" + device
	db := storetest.Prepare(t, storetest.SQLite(t), storetest.GoServerFirst)
	if _, err := db.Exec(context.Background(), `INSERT INTO peers (id, hostname, ip, os) VALUES (?, 'nd-install-01', '', 'Linux')`, device); err != nil {
		t.Fatal(err)
	}
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		if c.Target == "/api/peers/"+device {
			return routetest.Reply{Status: 200, Body: `{"id":"` + device + `","hostname":"nd-install-01"}`}
		}
		return routetest.Reply{Status: 404, Body: `{"error":"not found"}`}
	}
	w := routetest.New(t, routetest.Options{DB: db, API: api})
	a := w.As("admin")
	wz := newAdmin(t, env)
	fleet := &installFleet{capable: true}
	svc := w.Server.Deps().Wazuh
	svc.SetAgentFleet(fleet)

	body, _ := json.Marshal(map[string]any{"name": "Install " + version.String(), "api_url": env["WAZUH_API_URL"], "ca_certs": env["CA"]})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)
	login, _ := json.Marshal(map[string]string{"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"]})
	var setup core.SetupResult
	data(t, a.Do("POST", base+"/"+made.ID+"/setup", string(login)), &setup)
	if !setup.OK {
		t.Fatalf("setup: %s", setup.Error)
	}
	var agentID string
	t.Cleanup(func() {
		if agentID != "" {
			wz.api("DELETE", "/agents?agents_list="+agentID+"&status=all&older_than=0s", nil)
		}
	})

	// Right after the setup Wazuh can answer with the old permissions for
	// a moment (seen in CI): try for at most a minute
	var res routetest.Answer
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(3 * time.Second) {
		res = a.Do("POST", "/api/devices/"+device+"/wazuh/agent", `{"connection_id":"`+made.ID+`","manager_address":"wazuh.example.lan"}`)
		if res.Status != http.StatusBadGateway || time.Now().After(deadline) {
			break
		}
	}
	var out struct {
		AgentState core.AgentJobView `json:"agent_state"`
	}
	data(t, res, &out)
	agentID = out.AgentState.AgentID
	if out.AgentState.State != core.AgentInstalling || agentID == "" || out.AgentState.Version != version.String() || len(fleet.jobs) != 1 {
		t.Fatalf("install: %+v, %d jobs", out.AgentState, len(fleet.jobs))
	}

	// Wazuh has the agent under NeoDesk's name, never connected
	var listed struct {
		Data struct {
			Items []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wz.api("GET", "/agents?name="+name+"&select=id,name,status", nil), &listed)
	if len(listed.Data.Items) != 1 || listed.Data.Items[0].ID != agentID || listed.Data.Items[0].Status != "never_connected" {
		t.Fatalf("Wazuh's agent: %+v", listed.Data.Items)
	}
	var keyed struct {
		Data struct {
			Items []struct {
				Key string `json:"key"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wz.api("GET", "/agents/"+agentID+"/key", nil), &keyed)
	line, err := base64.StdEncoding.DecodeString(keyed.Data.Items[0].Key)
	if err != nil {
		t.Fatal("the key Wazuh answers is not base64")
	}
	fields := strings.Fields(string(line))
	if len(fields) != 4 || fields[0] != agentID || fields[1] != name {
		t.Fatalf("Wazuh's key line has %d fields", len(fields))
	}
	key := fields[3]

	// The task holds no key; the packages carry hashes read from Wazuh
	var job struct {
		Manager struct {
			Address string `json:"address"`
			Version string `json:"version"`
		} `json:"manager"`
		Packages []core.AgentPackage `json:"packages"`
		Labels   map[string]string   `json:"labels"`
	}
	if strings.Contains(string(fleet.jobs[0]), key) {
		t.Fatal("the task holds the key")
	}
	if err := json.Unmarshal(fleet.jobs[0], &job); err != nil {
		t.Fatal(err)
	}
	hex128 := regexp.MustCompile(`^[0-9a-f]{128}$`)
	debs := 0
	for _, p := range job.Packages {
		if p.OS != "linux" || p.Version != version.String() || !hex128.MatchString(p.SHA512) || !strings.HasPrefix(p.URL, "https://packages.wazuh.com/4.x/") {
			t.Errorf("package %+v", p)
		}
		if p.Format == "deb" && p.Arch == "x86_64" {
			debs++
		}
	}
	if debs != 1 || job.Manager.Address != "wazuh.example.lan" || job.Manager.Version != version.String() || job.Labels["neodesk.device_id"] != device {
		t.Errorf("job: %+v", job)
	}
	t.Logf("Wazuh %s: %d packages named for Linux", version, len(job.Packages))

	// The agent is the device's, as registered, at once
	var one core.AgentView
	data(t, a.Do("GET", base+"/"+made.ID+"/agents/"+agentID, ""), &one)
	if one.DeviceID != device || one.LinkKind != core.LinkRegistered {
		t.Errorf("the registered agent: %+v", one)
	}

	// The key: sealed in the table, handed out as the enrolment, gone
	// after the device's answer names the agent
	var sealed string
	if err := db.QueryRow(context.Background(), `SELECT key_sealed FROM wazuh_enrolments WHERE device_id = ?`, device).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if sealed == "" || strings.Contains(sealed, key) {
		t.Fatal("the stored key is not sealed")
	}
	var e struct {
		AgentID string `json:"agent_id"`
		Key     string `json:"key"`
	}
	_ = json.Unmarshal(svc.Enrolment(context.Background(), device, fleet.jobs[0]), &e)
	if e.AgentID != agentID || e.Key != key {
		t.Fatal("the enrolment doesn't carry Wazuh's key for the agent")
	}
	svc.RunAnswered(context.Background(), device, out.AgentState.RunID, "success",
		json.RawMessage(`{"output":"connected","changes":["installed","config","keys","service"],"wazuh_agent":{"agent_id":"`+agentID+`","version":"`+version.String()+`"}}`))
	var left int
	_ = db.QueryRow(context.Background(), `SELECT COUNT(*) FROM wazuh_enrolments`).Scan(&left)
	if left != 0 {
		t.Errorf("%d enrolments left after the confirmation", left)
	}
	if got := auditActions(w, "wazuh_agent_install"); len(got) != 2 {
		t.Errorf("audit: %q", got)
	}
	for _, row := range w.AuditRows() {
		if strings.Contains(row, key) {
			t.Fatal("the key is in the audit log")
		}
	}

	// Deleted again, as NeoDesk's removal will
	wz.api("DELETE", "/agents?agents_list="+agentID+"&status=all&older_than=0s", nil)
	_ = json.Unmarshal(wz.api("GET", "/agents?name="+name+"&select=id", nil), &listed)
	if len(listed.Data.Items) != 0 {
		t.Errorf("the agent is still there: %+v", listed.Data.Items)
	}
	agentID = ""
}
