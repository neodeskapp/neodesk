package wazuh_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// liveDevices are the devices of the rollout's live steps, by id, with
// their host names (the console's device lookup answers them).
var liveDevices = map[string]string{"990000013": "nd-upgrade-01"}

// liveRollout runs the steps of plan part C4 against the manager of
// TestLiveAgentInstall, with agents in containers of their own on its
// network (.github/test-wazuh/up.sh device-agent): the device side is
// what NeoDesk's job does there, done by the test.
type liveRollout struct {
	t       *testing.T
	env     map[string]string
	w       *routetest.World
	a       *routetest.Agent
	db      *store.DB
	svc     *core.Service
	fleet   *installFleet
	wz      *admin
	conn    string
	version core.Version
}

// upSh runs .github/test-wazuh/up.sh with the run's directory, stdin as
// given (a key travels only there).
func (lv *liveRollout) upSh(stdin string, args ...string) {
	lv.t.Helper()
	dir := filepath.Dir(os.Getenv("NEODESK_WAZUH_ENV"))
	cmd := exec.Command("bash", append([]string{filepath.Join("..", "..", "..", "..", ".github", "test-wazuh", "up.sh"), args[0], dir}, args[1:]...)...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		lv.t.Fatalf("up.sh %s: %v\n%s", args[0], err, out)
	}
}

// install has NeoDesk install the agent of version on a device whose
// container runs it: NeoDesk registers the agent and issues its key, the
// container takes the key as the job writes it, and the device answers
// with the key's fingerprint.
func (lv *liveRollout) install(device, host, container string, version core.Version) string {
	t := lv.t
	t.Helper()
	ctx := context.Background()
	if _, err := lv.db.Exec(ctx, `INSERT INTO peers (id, hostname, ip, os) VALUES (?, ?, '', 'Linux')`, device, host); err != nil {
		t.Fatal(err)
	}
	var res routetest.Answer
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(3 * time.Second) {
		res = lv.a.Do("POST", "/api/devices/"+device+"/wazuh/agent", `{"connection_id":"`+lv.conn+`"}`)
		if res.Status != http.StatusBadGateway || time.Now().After(deadline) {
			break
		}
	}
	var out struct {
		AgentState core.AgentJobView `json:"agent_state"`
	}
	data(t, res, &out)
	agent := out.AgentState.AgentID
	t.Cleanup(func() { lv.wz.api("DELETE", "/agents?agents_list="+agent+"&status=all&older_than=0s", nil) })
	raw, decision := lv.svc.Enrolment(ctx, device, out.AgentState.RunID, lv.fleet.jobs[len(lv.fleet.jobs)-1], lv.fleet.DeviceKey(device))
	var e struct {
		AgentID   string `json:"agent_id"`
		AgentName string `json:"agent_name"`
		Key       string `json:"key"`
	}
	if json.Unmarshal(raw, &e) != nil || decision != core.EnrolmentSend || e.AgentID != agent {
		t.Fatal("no enrolment for the device")
	}
	lv.upSh("", "device-agent", container, version.String())
	lv.upSh(e.AgentID+" "+e.AgentName+" any "+e.Key+"\n", "device-agent-keys", container)
	report := `{"installed":true,"managed":true,"agent_id":"` + agent + `","key_fp":"` + core.KeyFingerprint(e.Key) + `","version":"` + version.String() + `"}`
	lv.svc.RunAnswered(ctx, device, out.AgentState.RunID, "success", json.RawMessage(`{"output":"connected","wazuh_agent":`+report+`}`))
	if _, err := lv.db.Exec(ctx, `INSERT INTO device_telemetry_snapshots (device_id, kind, payload, received_at) VALUES (?, 'wazuh_agent', ?, CURRENT_TIMESTAMP)`,
		device, report); err != nil {
		t.Fatal(err)
	}
	return agent
}

// sync runs the connection's agent sync, waiting for one in work.
func (lv *liveRollout) sync() {
	lv.t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		_, err := lv.svc.SyncAgentsNow(context.Background(), lv.conn)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			lv.t.Fatal(err)
		}
	}
}

// state is the device's agent on the connection as the device route
// answers it.
func (lv *liveRollout) state(device string) core.AgentJobView {
	lv.t.Helper()
	var states struct {
		AgentStates []core.AgentJobView `json:"agent_states"`
	}
	data(lv.t, lv.a.Do("GET", "/api/devices/"+device+"/wazuh", ""), &states)
	if len(states.AgentStates) != 1 {
		lv.t.Fatalf("states %+v", states.AgentStates)
	}
	return states.AgentStates[0]
}

// An agent one version behind the manager that NeoDesk installed is
// upgraded through Wazuh's upgrade module from the device's Upgrade
// action, and the sync then reads the manager's version. Wazuh answers
// an agent that started a minute ago with an error at once (measured on
// 4.14.11): the action is asked again until Wazuh takes it.
func (lv *liveRollout) upgrade(t *testing.T) {
	lv.t = t
	if lv.version.Patch == 0 {
		t.Skipf("Wazuh %s has no older patch release to start from", lv.version)
	}
	prev := core.Version{Major: lv.version.Major, Minor: lv.version.Minor, Patch: lv.version.Patch - 1}
	device := "990000013"
	agent := lv.install(device, "nd-upgrade-01", "upgrade-01", prev)
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(5 * time.Second) {
		lv.sync()
		if st := lv.state(device); st.State == core.AgentOutdated && st.AgentID == agent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not outdated: %+v", lv.state(device))
		}
	}
	asked := 0
	ask := func() {
		asked++
		var out struct {
			AgentState core.AgentJobView `json:"agent_state"`
		}
		data(t, lv.a.Do("POST", "/api/devices/"+device+"/wazuh/agent/upgrade", `{"connection_id":"`+lv.conn+`"}`), &out)
		if u := out.AgentState.Upgrade; u == nil || u.ToVersion != lv.version.String() || u.FromVersion != prev.String() {
			t.Fatalf("upgrade: %+v", out.AgentState.Upgrade)
		}
	}
	ask()
	for deadline := time.Now().Add(8 * time.Minute); ; time.Sleep(10 * time.Second) {
		lv.svc.FollowUpgrades(context.Background())
		lv.sync()
		st := lv.state(device)
		// Wazuh closes the task a little after the agent came back with
		// its new version
		if st.State == core.AgentConnected && strings.HasSuffix(st.Version, lv.version.String()) && st.Upgrade != nil &&
			st.Upgrade.State == core.UpgradeUpdated {
			break
		}
		if st.Upgrade != nil && st.Upgrade.State == core.UpgradeFailed && asked < 5 {
			ask()
		}
		if time.Now().After(deadline) {
			t.Fatalf("not upgraded after %d asks: %+v, upgrade %+v", asked, st, st.Upgrade)
		}
	}
	t.Logf("Wazuh %s upgraded agent %s from %s after %d asks", lv.version, agent, prev, asked)
	if got := auditActions(lv.w, "wazuh_agent_upgrade_requested"); len(got) != asked {
		t.Errorf("audit %q", got)
	}
	finished := auditActions(lv.w, "wazuh_agent_upgrade_finished")
	if len(finished) == 0 || !strings.Contains(finished[len(finished)-1], "updated") {
		t.Errorf("audit %q", finished)
	}
}
