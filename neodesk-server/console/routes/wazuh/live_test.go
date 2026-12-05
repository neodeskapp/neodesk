package wazuh_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// liveWazuh reads the settings .github/test-wazuh/up.sh wrote for the
// Wazuh it started, from the file NEODESK_WAZUH_ENV names.
func liveWazuh(t *testing.T) map[string]string {
	t.Helper()
	path := os.Getenv("NEODESK_WAZUH_ENV")
	if path == "" {
		t.Skip("NEODESK_WAZUH_ENV names no running Wazuh: start one with .github/test-wazuh/up.sh start <version> <dir>")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			env[k] = v
		}
	}
	ca, err := os.ReadFile(env["WAZUH_CA_FILE"])
	if err != nil {
		t.Fatal(err)
	}
	env["CA"] = string(ca)
	return env
}

// admin talks to Wazuh as its admin, outside NeoDesk: what a person does
// by hand on the Wazuh side.
type admin struct {
	t     *testing.T
	env   map[string]string
	http  *http.Client
	token string
}

func newAdmin(t *testing.T, env map[string]string) *admin {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(env["CA"]))
	return &admin{t: t, env: env, http: &http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}
}

func (a *admin) do(method, url string, body any, auth func(*http.Request)) []byte {
	a.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, url, r)
	req.Header.Set("Content-Type", "application/json")
	auth(req)
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		a.t.Fatalf("%s %s: %d %s", method, url, res.StatusCode, out)
	}
	return out
}

func (a *admin) api(method, path string, body any) []byte {
	a.t.Helper()
	if a.token == "" {
		out := a.do("POST", a.env["WAZUH_API_URL"]+"/security/user/authenticate", nil, func(r *http.Request) {
			r.SetBasicAuth(a.env["WAZUH_API_ADMIN_USER"], a.env["WAZUH_API_ADMIN_PASSWORD"])
		})
		var tok struct {
			Data struct{ Token string } `json:"data"`
		}
		_ = json.Unmarshal(out, &tok)
		a.token = tok.Data.Token
	}
	return a.do(method, a.env["WAZUH_API_URL"]+path, body, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+a.token) })
}

func (a *admin) indexer(method, path string, body any) []byte {
	a.t.Helper()
	return a.do(method, a.env["WAZUH_INDEXER_URL"]+path, body, func(r *http.Request) {
		r.SetBasicAuth(a.env["WAZUH_INDEXER_ADMIN_USER"], a.env["WAZUH_INDEXER_ADMIN_PASSWORD"])
	})
}

type liveResult struct {
	OK           bool              `json:"ok"`
	Version      string            `json:"version"`
	Capabilities []core.Capability `json:"capabilities"`
	Stages       []core.Stage      `json:"stages"`
	Missing      []core.Permission `json:"missing_permissions"`
	Unreadable   []string          `json:"unreadable_indices"`
}

// TestLiveConnection runs against a fresh Wazuh that up.sh started (CI
// does for every version of versions.txt): the setup creates NeoDesk's
// narrow users from the admin login, a connection with those users tests
// green stage by stage and reports what the version can do; then, with
// one permission taken from the role and one index pattern from the
// indexer role, the test names exactly those two; a second setup repairs
// both.
func TestLiveConnection(t *testing.T) {
	env := liveWazuh(t)
	want, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok {
		t.Fatalf("WAZUH_VERSION %q", env["WAZUH_VERSION"])
	}
	w := routetest.New(t, routetest.Options{DB: storetest.Migrated(t)})
	a := w.As("admin")
	// The containers are on a private network: the integrations' default
	// address rule lets them through, as it does a Wazuh on the LAN
	body, _ := json.Marshal(map[string]any{"name": "Wazuh " + want.String(), "api_url": env["WAZUH_API_URL"],
		"indexer_url": env["WAZUH_INDEXER_URL"], "ca_certs": env["CA"], "request_budget_count": 120})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)

	setUp := func() {
		t.Helper()
		login, _ := json.Marshal(map[string]string{
			"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"],
			"indexer_user": env["WAZUH_INDEXER_ADMIN_USER"], "indexer_password": env["WAZUH_INDEXER_ADMIN_PASSWORD"],
		})
		var res core.SetupResult
		data(t, a.Do("POST", base+"/"+made.ID+"/setup", string(login)), &res)
		if !res.OK {
			t.Fatalf("setup: %+v", res)
		}
	}
	test := func() liveResult {
		t.Helper()
		var res liveResult
		data(t, a.Do("POST", base+"/"+made.ID+"/test", "{}"), &res)
		return res
	}

	setUp()
	res := test()
	for _, st := range res.Stages {
		skipped := st.State == core.StateSkipped && st.ID == core.StageIndexerIndex
		if st.State != core.StateOK && !skipped {
			t.Errorf("%s %s: %s: %s", st.ID, st.Subject, st.State, st.Message)
		}
	}
	if !res.OK || res.Version != want.String() || len(res.Missing) != 0 || len(res.Unreadable) != 0 {
		t.Fatalf("test: ok %v version %q missing %v unreadable %v", res.OK, res.Version, res.Missing, res.Unreadable)
	}
	// What the version can do, and why not
	caps := map[string]core.Capability{}
	for _, c := range res.Capabilities {
		caps[c.ID] = c
	}
	newer := want.AtLeast(core.V(4, 13, 0))
	for _, id := range []string{"hot_reload", "inventory"} {
		if caps[id].Available != newer || (caps[id].Reason == "") == !newer {
			t.Errorf("Wazuh %s %s: %+v", want, id, caps[id])
		}
	}
	if caps["inventory_extended"].Available != want.AtLeast(core.V(4, 14, 0)) || !caps["events_api"].Available || !caps["vulnerabilities"].Available {
		t.Errorf("Wazuh %s: %+v", want, caps)
	}
	for _, st := range res.Stages {
		if st.ID == core.StageIndexerIndex && st.Subject == "wazuh-states-inventory-*" {
			if newer && st.State != core.StateOK || !newer && (st.State != core.StateSkipped || st.Message != "Wazuh has inventory from version 4.13 on.") {
				t.Errorf("Wazuh %s inventory: %+v", want, st)
			}
		}
	}
	// The narrow user reads the agents: the manager is agent 000
	c, err := w.Server.Deps().Wazuh.Connection(t.Context(), made.ID)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := w.Server.Deps().Wazuh.Client(c)
	if err != nil {
		t.Fatal(err)
	}
	page, err := cl.Agents(t.Context(), core.AgentQuery{})
	if err != nil || len(page.Agents) == 0 || page.Agents[0].ID != "000" {
		t.Fatalf("agents: %+v %v", page, err)
	}

	// Someone narrows the roles on the Wazuh side
	adm := newAdmin(t, env)
	var policies struct {
		Data struct {
			Items []struct {
				ID     int    `json:"id"`
				Name   string `json:"name"`
				Policy struct {
					Actions   []string `json:"actions"`
					Resources []string `json:"resources"`
				} `json:"policy"`
			} `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(adm.api("GET", "/security/policies?limit=500", nil), &policies)
	narrowed := false
	for _, p := range policies.Data.Items {
		if p.Name != "neodesk_agents" {
			continue
		}
		var actions []string
		for _, act := range p.Policy.Actions {
			if act != "agent:upgrade" {
				actions = append(actions, act)
			}
		}
		adm.api("PUT", fmt.Sprintf("/security/policies/%d", p.ID), map[string]any{"policy": map[string]any{
			"actions": actions, "resources": p.Policy.Resources, "effect": "allow"}})
		narrowed = true
	}
	if !narrowed {
		t.Fatal("no policy neodesk_agents")
	}
	roles := core.V4Roles()
	var patterns []string
	for _, p := range roles.Indexer.Indices {
		if p.Pattern != "wazuh-states-vulnerabilities-*" {
			patterns = append(patterns, p.Pattern)
		}
	}
	adm.indexer("PUT", "/_plugins/_security/api/roles/"+roles.Indexer.Name, map[string]any{
		"cluster_permissions": roles.Indexer.Cluster,
		"index_permissions":   []map[string]any{{"index_patterns": patterns, "allowed_actions": roles.Indexer.Actions}},
	})

	res = test()
	var missing []string
	for _, p := range res.Missing {
		missing = append(missing, p.String())
	}
	if res.OK || strings.Join(missing, ",") != "agent:upgrade on agent:id:*" || strings.Join(res.Unreadable, ",") != "wazuh-states-vulnerabilities-*" {
		t.Errorf("narrowed: ok %v missing %v unreadable %v", res.OK, missing, res.Unreadable)
	}

	// A second setup repairs both
	setUp()
	if res = test(); !res.OK || len(res.Missing) != 0 || len(res.Unreadable) != 0 {
		t.Errorf("after the repair: ok %v missing %v unreadable %v", res.OK, res.Missing, res.Unreadable)
	}
}
