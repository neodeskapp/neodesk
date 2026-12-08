package wazuh_test

import (
	"context"
	"encoding/json"
	"net/http"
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
// them with their fields and links nothing by itself: the label is the
// strongest suggestion (W60), a person confirms it through the route and
// the link is made. The device's route then answers the agent to an
// account with device.security_view and refuses one without. A second
// connection narrowed to a Wazuh group reads only that group's agent. The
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
	if _, err := db.Exec(context.Background(), `INSERT INTO peers (id, hostname, ip) VALUES ('`+labelled+`', 'pc-labelled', ''), ('`+never+`', 'nd-never-01', '')`); err != nil {
		t.Fatal(err)
	}
	// The console reads devices from the API server: it knows these two
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		if id, ok := strings.CutPrefix(c.Target, "/api/peers/"); ok && (id == labelled || id == never) {
			return routetest.Reply{Status: 200, Body: `{"id":"` + id + `","hostname":"h"}`}
		}
		return routetest.Reply{Status: 404, Body: `{"error":"not found"}`}
	}
	w := routetest.New(t, routetest.Options{DB: db, API: api})
	a := w.As("admin")
	wz := newAdmin(t, env)
	// An agent registered through the API that never connects
	wz.api("POST", "/agents", map[string]string{"name": "nd-never-01"})

	connect := func(name, group string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"name": name, "api_url": env["WAZUH_API_URL"], "indexer_url": env["WAZUH_INDEXER_URL"],
			"ca_certs": env["CA"], "agent_group": group, "sync": map[string]bool{"agents": true}})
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
		return base + "/" + made.ID
	}
	// Right after the setup Wazuh can answer with the old permissions for
	// a moment (seen in CI): sync until the list and the label read work,
	// for at most a minute
	syncUntil := func(conn string, done func(core.SyncResult) bool) core.SyncResult {
		t.Helper()
		var res core.SyncResult
		deadline := time.Now().Add(time.Minute)
		for {
			res = core.SyncResult{}
			data(t, a.Do("POST", conn+"/sync", "{}"), &res)
			if (res.Error == "" && done(res)) || time.Now().After(deadline) {
				return res
			}
			time.Sleep(3 * time.Second)
		}
	}

	conn := connect("Agents "+version.String(), "")
	res := syncUntil(conn, func(r core.SyncResult) bool { return r.Complete && r.LabelsRead == 1 })
	t.Logf("Wazuh %s: one sync read %d agents and %d labels with %d HTTP requests in %d ms", version, res.Agents, res.LabelsRead, res.Requests, res.DurationMS)
	if res.Error != "" || !res.Complete || res.Agents != 3 || res.Total != 3 || res.LabelsRead != 1 || res.Hidden != 0 || res.Linked != 0 {
		t.Fatalf("sync: %+v", res)
	}
	// The sign-in (unless an earlier try left a token), the API's root
	// for the version, one page of agents, two manager identity requests
	// and one label read
	if res.Requests < 5 || res.Requests > 6 {
		t.Errorf("the sync sent %d requests, want 5 or 6", res.Requests)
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
		live.LabelDeviceID != labelled || live.DeviceID != "" || live.HiddenCount != 0 || live.Outdated {
		t.Errorf("the labelled agent: %+v", live)
	}
	nc := byName["nd-never-01"]
	if nc.Status != "never_connected" || nc.IP != "any" || nc.Version != "" || nc.LastKeepAliveAt != 0 || nc.DeviceID != "" || nc.HiddenCount != 0 {
		t.Errorf("the never-connected agent: %+v", nc)
	}

	// The label is a suggestion, the strongest one; the never-connected
	// agent's name suggests the other device
	var sugg struct {
		Suggestions []core.SuggestionView `json:"suggestions"`
	}
	data(t, a.Do("GET", conn+"/suggestions", ""), &sugg)
	if len(sugg.Suggestions) != 2 || sugg.Suggestions[0].AgentID != live.AgentID || sugg.Suggestions[0].DeviceID != labelled ||
		strings.Join(sugg.Suggestions[0].Reasons, ",") != core.ReasonLabel || sugg.Suggestions[1].AgentID != nc.AgentID ||
		sugg.Suggestions[1].DeviceID != never || strings.Join(sugg.Suggestions[1].Reasons, ",") != core.ReasonHostName {
		t.Fatalf("suggestions: %+v", sugg.Suggestions)
	}
	var out struct {
		Outcomes []core.Outcome `json:"outcomes"`
	}
	data(t, a.Do("POST", conn+"/suggestions/confirm", `{"pairs":[{"agent_id":"`+live.AgentID+`","device_id":"`+labelled+`"}]}`), &out)
	if len(out.Outcomes) != 1 || out.Outcomes[0].Outcome != "confirmed" {
		t.Fatalf("confirm: %+v", out)
	}
	var one core.AgentView
	data(t, a.Do("GET", conn+"/agents/"+live.AgentID, ""), &one)
	if one.DeviceID != labelled || one.LinkKind != core.LinkConfirmed {
		t.Errorf("the confirmed agent: %+v", one)
	}

	// The device's route: the agent for an account with
	// device.security_view (the admin), nothing for one without (the
	// operator holds device.view only)
	var dev struct {
		DeviceID string `json:"device_id"`
		Agents   []struct {
			AgentID string `json:"agent_id"`
			Name    string `json:"name"`
			Status  string `json:"status"`
			Version string `json:"version"`
		} `json:"agents"`
	}
	data(t, a.Do("GET", "/api/devices/"+labelled+"/wazuh", ""), &dev)
	if len(dev.Agents) != 1 || dev.Agents[0].AgentID != live.AgentID || dev.Agents[0].Name != env["WAZUH_AGENT_NAME"] ||
		dev.Agents[0].Status != "active" || dev.Agents[0].Version != version.String() {
		t.Errorf("the device's agent: %+v", dev)
	}
	if got := w.As("operator").Do("GET", "/api/devices/"+labelled+"/wazuh", ""); got.Status != http.StatusForbidden || strings.Contains(got.Body, live.AgentID) {
		t.Errorf("without device.security_view: %d %s", got.Status, got.Body)
	}

	liveActiveResponse(t, w, labelled, version)

	var cov core.Coverage
	data(t, a.Do("GET", conn+"/coverage", ""), &cov)
	if cov.Devices != 2 || cov.DevicesWithoutAgent != 1 || cov.Agents != 3 || cov.AgentsWithoutDevice != 1 || cov.Active != 2 ||
		cov.NeverConnected != 1 || cov.Disconnected != 0 || cov.Outdated != 0 || cov.ManagerVersion != version.String() || !cov.LastSyncComplete {
		t.Errorf("coverage: %+v", cov)
	}

	// The second sync reads no labels: nothing changed, the token is kept
	// (the API's root, the agents and the two identity requests)
	data(t, a.Do("POST", conn+"/sync", "{}"), &res)
	t.Logf("Wazuh %s: a second sync sent %d HTTP requests", version, res.Requests)
	if res.Requests != 4 || res.LabelsRead != 0 || !res.Complete || res.Linked != 0 {
		t.Errorf("second sync: %+v", res)
	}

	// A connection narrowed to a group reads that group's agents only:
	// the live agent goes into the group, the never-connected one stays out
	wz.api("POST", "/groups", map[string]string{"group_id": "nd-live-group"})
	wz.api("PUT", "/agents/"+live.AgentID+"/group/nd-live-group", nil)
	grouped := connect("Group "+version.String(), "nd-live-group")
	res = syncUntil(grouped, func(r core.SyncResult) bool { return r.Complete && r.Agents == 1 })
	t.Logf("Wazuh %s: a sync of the group read %d agents with %d HTTP requests", version, res.Agents, res.Requests)
	if res.Error != "" || !res.Complete || res.Agents != 1 || res.Total != 1 {
		t.Fatalf("group sync: %+v", res)
	}
	data(t, a.Do("GET", grouped+"/agents", ""), &list)
	if len(list.Agents) != 1 || list.Agents[0].AgentID != live.AgentID {
		t.Errorf("the group's agents: %+v", list.Agents)
	}
}
