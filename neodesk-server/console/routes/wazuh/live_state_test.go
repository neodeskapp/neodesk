package wazuh_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

func TestLiveDeviceState(t *testing.T) {
	env := liveWazuh(t)
	version, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok || env["WAZUH_STATE_FIXTURE"] != "1" {
		t.Fatal("start the fixture with --agent --state")
	}
	db := storetest.Prepare(t, storetest.SQLite(t), storetest.GoServerFirst)
	id := env["WAZUH_AGENT_DEVICE_ID"]
	if _, err := db.Exec(t.Context(), `INSERT INTO peers (id, hostname) VALUES (?, ?)`, id, env["WAZUH_AGENT_NAME"]); err != nil {
		t.Fatal(err)
	}
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		if c.Target == "/api/peers/"+id {
			return routetest.Reply{Status: http.StatusOK, Body: fmt.Sprintf(`{"id":%q,"hostname":"state-fixture"}`, id)}
		}
		return routetest.Reply{Status: http.StatusNotFound, Body: `{"error":"not found"}`}
	}
	w := routetest.New(t, routetest.Options{DB: db, API: api})
	a := w.As("admin")
	body, _ := json.Marshal(map[string]string{"name": "Device state " + version.String(), "api_url": env["WAZUH_API_URL"],
		"indexer_url": env["WAZUH_INDEXER_URL"], "ca_certs": env["CA"]})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)
	conn := base + "/" + made.ID
	login, _ := json.Marshal(map[string]string{"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"],
		"indexer_user": env["WAZUH_INDEXER_ADMIN_USER"], "indexer_password": env["WAZUH_INDEXER_ADMIN_PASSWORD"]})
	var setup core.SetupResult
	data(t, a.Do("POST", conn+"/setup", string(login)), &setup)
	if !setup.OK {
		t.Fatalf("setup: %s", setup.Error)
	}
	wait := func(what string, timeout time.Duration, check func() bool) {
		t.Helper()
		end := time.Now().Add(timeout)
		for !check() {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(time.Second)
		}
	}
	var connSync core.SyncResult
	wait("agent sync", time.Minute, func() bool {
		data(t, a.Do("POST", conn+"/sync", "{}"), &connSync)
		return connSync.Complete && connSync.Error == ""
	})
	var list struct {
		Agents []core.AgentView `json:"agents"`
	}
	data(t, a.Do("GET", conn+"/agents", ""), &list)
	var ag core.AgentView
	for _, agent := range list.Agents {
		if agent.Name == env["WAZUH_AGENT_NAME"] {
			ag = agent
		}
	}
	if ag.AgentID == "" || ag.RegisteredAt == 0 {
		t.Fatal("agent registration is missing")
	}
	data(t, a.Do("PUT", conn+"/agents/"+ag.AgentID+"/link", fmt.Sprintf(`{"device_id":%q}`, id)), &ag)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Server.Deps().Wazuh.RunDeviceState(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })

	path := "/api/devices/" + id + "/wazuh"
	var device struct {
		Agents []core.DeviceAgent `json:"agents"`
	}
	snapshot := func() *core.DeviceState {
		t.Helper()
		data(t, a.Do("GET", path, ""), &device)
		if len(device.Agents) != 1 || device.Agents[0].State == nil {
			t.Fatal("the linked agent has no device state")
		}
		return device.Agents[0].State
	}
	var detail struct {
		StateSync map[string]core.StateSyncView `json:"state_sync"`
	}
	var st *core.DeviceState
	wait("device state", 60*time.Second, func() bool {
		st = snapshot()
		if st.Vulnerabilities != nil && st.SCA != nil && st.InventoryState != "awaiting_sync" {
			return true
		}
		data(t, a.Do("GET", conn, ""), &detail)
		for kind, stage := range detail.StateSync {
			if stage.Error != "" {
				t.Fatalf("%s sync: %+v", kind, stage)
			}
		}
		return false
	})
	v := st.Vulnerabilities
	if v.Critical != 1 || v.High != 0 || v.Medium != 0 || v.Low != 0 || v.Worst == nil || v.Worst.ID != "CVE-2099-0001" ||
		v.Worst.Severity != "critical" || math.Abs(v.Worst.Score-9.8) > 0.001 || v.Detected == 0 {
		t.Fatalf("vulnerability summary: %+v", v)
	}
	if st.SCA.Score == nil || st.SCA.ScannedAt == 0 || len(st.SCA.Policies) == 0 || st.SCA.Policies[0].Pass+st.SCA.Policies[0].Fail == 0 {
		t.Fatalf("SCA had no real scanned policy: %+v", st.SCA)
	}
	score := 100.0
	for _, policy := range st.SCA.Policies {
		score = min(score, policy.Score)
	}
	if *st.SCA.Score != score {
		t.Fatalf("SCA device score %v, lowest policy score %v", *st.SCA.Score, score)
	}
	expectInventory := version.AtLeast(core.V(4, 13, 0))
	if expectInventory {
		if st.Inventory == nil || (st.Inventory.Serial == "" && len(st.Inventory.MACs) == 0) {
			t.Fatalf("missing inventory identity: %+v", st.Inventory)
		}
	} else if st.InventoryState != "unsupported_version" || st.Inventory != nil {
		t.Fatalf("inventory on an older Wazuh: %+v", st)
	}

	vulnPath := path + "/vulnerabilities?severity=critical&search=cve-2099&limit=1"
	var page core.StateList
	data(t, a.Do("GET", vulnPath, ""), &page)
	var findings []core.VulnerabilityItem
	if err := json.Unmarshal(page.Items, &findings); err != nil || page.State != "available" || page.Total != 1 ||
		len(findings) != 1 || findings[0].ID != v.Worst.ID || findings[0].Reference != "https://example.com/neodesk-test" {
		t.Fatalf("vulnerability page: %+v", page)
	}
	data(t, a.Do("GET", path+"/sca/"+st.SCA.Policies[0].ID+"/checks?limit=1", ""), &page)
	if page.State != "available" || page.Total < 1 {
		t.Fatalf("SCA checks: %+v", page)
	}
	data(t, a.Do("GET", path+"/inventory/network-cards?limit=1", ""), &page)
	if (expectInventory && (page.State != "available" || page.Total < 1)) || (!expectInventory && page.State != "unsupported_version") {
		t.Fatalf("network cards: %+v", page)
	}
	if got := w.As("operator").Do("GET", vulnPath, ""); got.Status != http.StatusForbidden || strings.Contains(got.Body, v.Worst.ID) {
		t.Errorf("without device.security_view: %d", got.Status)
	}
	data(t, a.Do("GET", conn, ""), &detail)
	t.Logf("Wazuh %s, HTTP requests: agents=%d vulnerabilities=%d sca=%d inventory=%d", version,
		connSync.Requests, detail.StateSync[core.SyncVulnerabilities].Requests,
		detail.StateSync[core.SyncSCA].Requests, detail.StateSync[core.SyncInventory].Requests)
}
