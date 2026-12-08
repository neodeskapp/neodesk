package wazuh_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The connection's policy switch and minimum version: off and empty by
// default, a minimum version that isn't X.Y.Z is refused, the warnings
// show only while the switch is on. The policy route needs server.config
// and answers no_policy for a kind of device NeoDesk makes none for.
func TestClientPolicyRoutes(t *testing.T) {
	w, id := agentWorld(t, nil)
	admin := w.As("super_admin")
	conn := base + "/" + id
	var c struct {
		SCAPolicy  bool     `json:"sca_policy"`
		MinVersion string   `json:"client_min_version"`
		Warnings   []string `json:"sca_policy_warnings"`
	}
	data(t, admin.Do("GET", conn, ""), &c)
	if c.SCAPolicy || c.MinVersion != "" || c.Warnings == nil || len(c.Warnings) != 0 {
		t.Errorf("default %+v", c)
	}
	for _, bad := range []string{"1.6", "v1.6.0", "1.6.0 -> c:id", "1.6.0-rc.1"} {
		if res := admin.Do("PATCH", conn, `{"client_min_version":"`+bad+`"}`); res.Status != http.StatusBadRequest ||
			!strings.Contains(res.Body, "invalid_client_min_version") {
			t.Errorf("%q: %d %s", bad, res.Status, res.Body)
		}
	}
	data(t, admin.Do("PATCH", conn, `{"sca_policy":true,"client_min_version":"1.6.0"}`), &c)
	if !c.SCAPolicy || c.MinVersion != "1.6.0" || len(c.Warnings) == 0 {
		t.Errorf("switched on %+v", c)
	}
	if res := w.As("operator").Do("GET", conn+"/sca-policy", ""); res.Status != http.StatusForbidden {
		t.Errorf("operator: %d", res.Status)
	}
	for _, q := range []string{"?os=macos", "?os=linux&product=neodesk-companion", "?product=neodesk-support"} {
		if res := admin.Do("GET", conn+"/sca-policy"+q, ""); res.Status != http.StatusBadRequest || !strings.Contains(res.Body, `"no_policy"`) {
			t.Errorf("%s: %d %s", q, res.Status, res.Body)
		}
	}
	// The audit entry names the minimum version's old and new value
	data(t, admin.Do("PATCH", conn, `{"client_min_version":"1.6.5"}`), nil)
	if got := auditActions(w, "wazuh_connection_changed"); len(got) == 0 || !strings.Contains(got[len(got)-1], `client_min_version "1.6.0" to "1.6.5"`) {
		t.Errorf("audit %q", got)
	}
	// With this installation's ID server set, the policy is a file: YAML,
	// named by its hash, not kept by anything on the way
	if res := admin.Do("PUT", "/api/settings/public-endpoints", `{"public_server_id":"desk.example.org"}`); res.Status != http.StatusOK {
		t.Fatalf("public endpoints: %d %s", res.Status, res.Body)
	}
	res := admin.Do("GET", conn+"/sca-policy?os=linux&product=neodesk-headless&format=deb", "")
	name := regexp.MustCompile(`^attachment; filename="(neodesk-client-[0-9a-f]{8}\.yml)"$`).FindStringSubmatch(res.Header.Get("Content-Disposition"))
	if res.Status != http.StatusOK || name == nil || res.Header.Get("Content-Type") != "application/yaml; charset=utf-8" ||
		res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download: %d %v", res.Status, res.Header)
	}
	if !strings.Contains(res.Body, "  file: '"+name[1]+"'\n") || !strings.Contains(res.Body, `desk\.example\.org`) ||
		!strings.Contains(res.Body, "c:dpkg-query -W neodesk-headless") || strings.Contains(res.Body, "950004") {
		t.Errorf("the file:\n%s", res.Body)
	}
}

// Installing through a connection whose agents sync is off is refused
// with agents_sync_off before anything reaches Wazuh or the fleet, and
// the device's state says the sync is off (#1010).
func TestInstallWithoutTheAgentsSyncIsRefused(t *testing.T) {
	w, id := agentWorld(t, nil)
	admin := w.As("super_admin")
	fleet := &installFleet{capable: true}
	w.Server.Deps().Wazuh.SetAgentFleet(fleet)
	if _, err := w.Server.Deps().Store.Exec(t.Context(), `UPDATE peers SET os = 'Ubuntu 22.04' WHERE id = '123456789'`); err != nil {
		t.Fatal(err)
	}
	data(t, admin.Do("PATCH", base+"/"+id, `{"sync":{"agents":false}}`), nil)
	if res := admin.Do("POST", "/api/devices/123456789/wazuh/agent", `{"connection_id":"`+id+`"}`); res.Status != http.StatusConflict ||
		!strings.Contains(res.Body, `"code":"agents_sync_off"`) {
		t.Errorf("install: %d %s", res.Status, res.Body)
	}
	if len(fleet.jobs) != 0 || len(auditActions(w, "wazuh_agent_install")) != 0 {
		t.Errorf("a refused install queued %d jobs or wrote its audit entry", len(fleet.jobs))
	}
	var dev struct {
		AgentStates []struct {
			AgentsSync bool `json:"agents_sync"`
		} `json:"agent_states"`
	}
	data(t, admin.Do("GET", "/api/devices/123456789/wazuh", ""), &dev)
	if len(dev.AgentStates) != 1 || dev.AgentStates[0].AgentsSync {
		t.Errorf("states %+v", dev.AgentStates)
	}
}
