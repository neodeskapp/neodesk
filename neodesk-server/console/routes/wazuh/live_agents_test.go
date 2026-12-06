package wazuh_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// The agent sync against a real manager (.github/test-wazuh/up.sh start
// <version> <dir> --agent): the manager's own agent 000, a real agent
// that carries the label neodesk.device_id, and an agent registered
// through the API that never connected (an agent's labels come from the
// agent itself, so a registered agent can't carry one). The sync stores
// them with their fields, links the labelled agent, suggests a device of
// the never-connected agent's name, and the coverage counts them; the
// requests one sync costs are logged and checked.
func TestLiveAgents(t *testing.T) {
	env := liveWazuh(t)
	version, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok {
		t.Fatalf("WAZUH_VERSION %q", env["WAZUH_VERSION"])
	}
	if env["WAZUH_AGENT_NAME"] == "" {
		t.Fatal("the fixture has no agent: start it with up.sh start <version> <dir> --agent")
	}
	labelled, never := env["WAZUH_AGENT_DEVICE_ID"], "990000002"
	db := storetest.Prepare(t, storetest.SQLite(t), storetest.GoServerFirst)
	for _, q := range []string{
		`INSERT INTO peers (id, hostname, ip) VALUES ('` + labelled + `', 'pc-labelled', ''), ('` + never + `', 'nd-never-01', '')`,
	} {
		if _, err := db.Exec(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	w := routetest.New(t, routetest.Options{DB: db})
	a := w.As("admin")
	wz := newAdmin(t, env)
	// An agent registered through the API that never connects
	wz.api("POST", "/agents", map[string]string{"name": "nd-never-01"})

	body, _ := json.Marshal(map[string]any{"name": "Agents " + version.String(), "api_url": env["WAZUH_API_URL"],
		"indexer_url": env["WAZUH_INDEXER_URL"], "ca_certs": env["CA"]})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)
	login, _ := json.Marshal(map[string]string{
		"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"],
		"indexer_user": env["WAZUH_INDEXER_ADMIN_USER"], "indexer_password": env["WAZUH_INDEXER_ADMIN_PASSWORD"],
	})
	var setup core.SetupResult
	data(t, a.Do("POST", base+"/"+made.ID+"/setup", string(login)), &setup)
	if !setup.OK {
		t.Fatalf("setup: %s", setup.Error)
	}
	conn := base + "/" + made.ID

	// Right after the setup Wazuh can answer with the old permissions for
	// a moment (seen in CI): sync until the list and the label read work,
	// for at most a minute
	var res core.SyncResult
	deadline := time.Now().Add(time.Minute)
	for {
		res = core.SyncResult{}
		data(t, a.Do("POST", conn+"/sync", "{}"), &res)
		if (res.Error == "" && res.Complete && res.LabelsRead == 1) || time.Now().After(deadline) {
			break
		}
		time.Sleep(3 * time.Second)
	}
	t.Logf("Wazuh %s: one sync read %d agents and %d labels with %d requests in %d ms", version, res.Agents, res.LabelsRead, res.Requests, res.DurationMS)
	if res.Error != "" || !res.Complete || res.Agents != 3 || res.Total != 3 || res.LabelsRead != 1 || res.Hidden != 0 {
		t.Fatalf("sync: %+v", res)
	}
	// One page of agents and one label read
	if res.Requests != 2 {
		t.Errorf("the sync sent %d requests, want 2", res.Requests)
	}

	var list struct {
		Agents []core.AgentView `json:"agents"`
	}
	data(t, a.Do("GET", conn+"/agents", ""), &list)
	byName := map[string]core.AgentView{}
	for _, ag := range list.Agents {
		byName[ag.Name] = ag
		if ag.Manager {
			byName["manager"] = ag
		}
	}
	m := byName["manager"]
	if m.AgentID != "000" || m.Status != "active" || m.Version != version.String() || m.LastKeepAliveAt != 0 || m.OS.Platform == "" {
		t.Errorf("manager's agent: %+v", m)
	}
	live := byName[env["WAZUH_AGENT_NAME"]]
	if live.Status != "active" || live.Version != version.String() || live.IP != env["WAZUH_AGENT_IP"] || live.OS.Platform == "" ||
		live.LastKeepAliveAt == 0 || live.RegisteredAt == 0 || live.Node == "" || strings.Join(live.Groups, ",") != "default" ||
		live.LabelDeviceID != labelled || live.DeviceID != labelled || live.LinkKind != core.LinkLabel || live.HiddenCount != 0 || live.Outdated {
		t.Errorf("the labelled agent: %+v", live)
	}
	nc := byName["nd-never-01"]
	if nc.Status != "never_connected" || nc.IP != "any" || nc.Version != "" || nc.LastKeepAliveAt != 0 || nc.DeviceID != "" || nc.HiddenCount != 0 {
		t.Errorf("the never-connected agent: %+v", nc)
	}

	var sugg struct {
		Suggestions []core.SuggestionView `json:"suggestions"`
	}
	data(t, a.Do("GET", conn+"/suggestions", ""), &sugg)
	if len(sugg.Suggestions) != 1 || sugg.Suggestions[0].AgentID != nc.AgentID || sugg.Suggestions[0].DeviceID != never ||
		strings.Join(sugg.Suggestions[0].Reasons, ",") != core.ReasonHostName {
		t.Errorf("suggestions: %+v", sugg.Suggestions)
	}

	var cov core.Coverage
	data(t, a.Do("GET", conn+"/coverage", ""), &cov)
	if cov.Devices != 2 || cov.DevicesWithoutAgent != 1 || cov.Agents != 3 || cov.AgentsWithoutDevice != 2 || cov.Active != 2 ||
		cov.NeverConnected != 1 || cov.Disconnected != 0 || cov.Outdated != 0 || cov.ManagerVersion != version.String() || !cov.LastSyncComplete {
		t.Errorf("coverage: %+v", cov)
	}

	// The second sync reads no labels: nothing changed
	data(t, a.Do("POST", conn+"/sync", "{}"), &res)
	t.Logf("Wazuh %s: a second sync sent %d requests", version, res.Requests)
	if res.Requests != 1 || res.LabelsRead != 0 || !res.Complete {
		t.Errorf("second sync: %+v", res)
	}
}
