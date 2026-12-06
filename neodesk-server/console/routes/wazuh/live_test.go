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
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// liveWazuh reads the settings .github/test-wazuh/up.sh wrote for the
// Wazuh it started, from the file NEODESK_WAZUH_ENV names. Without one the
// test is skipped, unless NEODESK_WAZUH_REQUIRED=1 (CI's Wazuh job sets
// it): a job whose fixture went missing fails instead of passing empty.
func liveWazuh(t *testing.T) map[string]string {
	t.Helper()
	path := os.Getenv("NEODESK_WAZUH_ENV")
	if path == "" {
		if os.Getenv("NEODESK_WAZUH_REQUIRED") == "1" {
			t.Fatal("NEODESK_WAZUH_REQUIRED=1 but NEODESK_WAZUH_ENV names no running Wazuh")
		}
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
// by hand on the Wazuh side. A failure prints the request and the status
// only; what Wazuh answered stays out of the (public) CI log.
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

func (a *admin) do(method, base, path string, body any, auth func(*http.Request)) []byte {
	a.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, base+path, r)
	req.Header.Set("Content-Type", "application/json")
	auth(req)
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: no answer", method, strings.SplitN(path, "?", 2)[0])
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		a.t.Fatalf("%s %s: status %d", method, strings.SplitN(path, "?", 2)[0], res.StatusCode)
	}
	return out
}

func (a *admin) api(method, path string, body any) []byte {
	a.t.Helper()
	if a.token == "" {
		out := a.do("POST", a.env["WAZUH_API_URL"], "/security/user/authenticate", nil, func(r *http.Request) {
			r.SetBasicAuth(a.env["WAZUH_API_ADMIN_USER"], a.env["WAZUH_API_ADMIN_PASSWORD"])
		})
		var tok struct {
			Data struct{ Token string } `json:"data"`
		}
		_ = json.Unmarshal(out, &tok)
		a.token = tok.Data.Token
	}
	return a.do(method, a.env["WAZUH_API_URL"], path, body, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+a.token) })
}

func (a *admin) indexer(method, path string, body any) []byte {
	a.t.Helper()
	return a.do(method, a.env["WAZUH_INDEXER_URL"], path, body, func(r *http.Request) {
		r.SetBasicAuth(a.env["WAZUH_INDEXER_ADMIN_USER"], a.env["WAZUH_INDEXER_ADMIN_PASSWORD"])
	})
}

// item is one entry of a security list.
type item struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Policy   struct {
		Actions   []string `json:"actions"`
		Resources []string `json:"resources"`
	} `json:"policy"`
}

func (a *admin) find(list, name string) *item {
	a.t.Helper()
	var out struct {
		Data struct {
			Items []item `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(a.api("GET", "/security/"+list+"?limit=500", nil), &out)
	for i := range out.Data.Items {
		if it := out.Data.Items[i]; it.Name == name || it.Username == name {
			return &it
		}
	}
	return nil
}

type liveResult struct {
	OK           bool              `json:"ok"`
	Stored       bool              `json:"stored"`
	Version      string            `json:"version"`
	Capabilities []core.Capability `json:"capabilities"`
	Stages       []core.Stage      `json:"stages"`
	Missing      []core.Permission `json:"missing_permissions"`
	Unreadable   []string          `json:"unreadable_indices"`
}

// wantStages is every stage of a green test on version v and its state:
// nothing more, nothing less. On a fresh install the vulnerability index
// does not exist (the test containers run no vulnerability scan), so
// that pattern has nothing to read yet; before 4.13 the inventory pattern
// is skipped.
func wantStages(v core.Version) map[string]string {
	want := map[string]string{
		"api.reachable": "ok", "api.tls": "ok", "api.login": "ok", "api.version": "ok",
		"indexer.reachable": "ok", "indexer.tls": "ok", "indexer.login": "ok", "indexer.health": "ok",
		"indexer.index wazuh-alerts-*":                 "ok",
		"indexer.index wazuh-states-vulnerabilities-*": "warning",
		"indexer.index wazuh-states-inventory-*":       "ok",
	}
	if !v.AtLeast(core.V(4, 13, 0)) {
		want["indexer.index wazuh-states-inventory-*"] = "skipped"
	}
	for _, p := range core.V4Roles().API.Permissions {
		want["api.permission "+p.String()] = "ok"
	}
	return want
}

func stageStates(res liveResult) map[string]string {
	got := map[string]string{}
	for _, st := range res.Stages {
		key := st.ID
		if st.Subject != "" {
			key += " " + st.Subject
		}
		got[key] = st.State
	}
	return got
}

func diffStages(want, got map[string]string) []string {
	var out []string
	for k, v := range want {
		if got[k] != v {
			out = append(out, fmt.Sprintf("%s: %q, want %q", k, got[k], v))
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			out = append(out, fmt.Sprintf("%s: %q, not expected", k, v))
		}
	}
	sort.Strings(out)
	return out
}

// TestLiveConnection runs against a fresh Wazuh that up.sh started (CI
// does for every version of versions.txt):
//
//   - the setup makes the connection's own narrow users from the admin
//     login, and the test passes with exactly the stages of that version
//     and its capabilities;
//   - with one permission taken from the role, a deny of one agent added
//     to it and one index pattern taken from the indexer role, the test
//     names exactly those; a second setup repairs all three;
//   - a second connection whose objects would carry the same names stops
//     before any change;
//   - deleting the connection with the admin login removes its objects.
func TestLiveConnection(t *testing.T) {
	env := liveWazuh(t)
	want, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok {
		t.Fatalf("WAZUH_VERSION %q", env["WAZUH_VERSION"])
	}
	db := storetest.Migrated(t)
	w := routetest.New(t, routetest.Options{DB: db})
	a := w.As("admin")
	// The containers are on a private network: the integrations' default
	// address rule lets them through, as it does a Wazuh on the LAN
	body, _ := json.Marshal(map[string]any{"name": "Wazuh " + want.String(), "api_url": env["WAZUH_API_URL"],
		"indexer_url": env["WAZUH_INDEXER_URL"], "ca_certs": env["CA"], "request_budget_count": 200})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)
	login, _ := json.Marshal(map[string]string{
		"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"],
		"indexer_user": env["WAZUH_INDEXER_ADMIN_USER"], "indexer_password": env["WAZUH_INDEXER_ADMIN_PASSWORD"],
	})
	setUp := func(id string) core.SetupResult {
		t.Helper()
		var res core.SetupResult
		data(t, a.Do("POST", base+"/"+id+"/setup", string(login)), &res)
		return res
	}
	test := func() liveResult {
		t.Helper()
		var res liveResult
		data(t, a.Do("POST", base+"/"+made.ID+"/test", "{}"), &res)
		return res
	}
	// Right after a change of a role, Wazuh can answer with the old
	// permissions for a moment (seen in CI, not locally): ask again for up
	// to half a minute until the change shows
	testUntil := func(done func(liveResult) bool) liveResult {
		t.Helper()
		res := test()
		for i := 0; i < 30 && !done(res); i++ {
			time.Sleep(time.Second)
			res = test()
		}
		return res
	}

	if res := setUp(made.ID); !res.OK {
		t.Fatalf("setup: %+v", res)
	}
	c, err := w.Server.Deps().Wazuh.Connection(t.Context(), made.ID)
	if err != nil {
		t.Fatal(err)
	}
	name := "neodesk-" + c.SetupSuffix
	if c.APIUser != name || c.IndexerUser != name {
		t.Fatalf("the connection's users: %q %q", c.APIUser, c.IndexerUser)
	}
	res := test()
	if d := diffStages(wantStages(want), stageStates(res)); len(d) > 0 || !res.OK || !res.Stored || res.Version != want.String() ||
		len(res.Missing) != 0 || len(res.Unreadable) != 0 {
		t.Fatalf("test on %s: ok %v stored %v version %q\n%s", want, res.OK, res.Stored, res.Version, strings.Join(d, "\n"))
	}
	caps := map[string]core.Capability{}
	for _, cp := range res.Capabilities {
		caps[cp.ID] = cp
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
	// The narrow user reads the agents: the manager is agent 000
	cl, err := w.Server.Deps().Wazuh.Client(c)
	if err != nil {
		t.Fatal(err)
	}
	page, err := cl.Agents(t.Context(), core.AgentQuery{})
	if err != nil || len(page.Agents) == 0 || page.Agents[0].ID != "000" {
		t.Fatalf("agents: %v", err)
	}

	// Someone narrows the roles on the Wazuh side
	adm := newAdmin(t, env)
	pol := adm.find("policies", name+"-agents")
	if pol == nil {
		t.Fatalf("no policy %s-agents", name)
	}
	var actions []string
	for _, act := range pol.Policy.Actions {
		if act != "agent:upgrade" {
			actions = append(actions, act)
		}
	}
	adm.api("PUT", fmt.Sprintf("/security/policies/%d", pol.ID), map[string]any{"policy": map[string]any{
		"actions": actions, "resources": pol.Policy.Resources, "effect": "allow"}})
	var created struct {
		Data struct {
			Items []item `json:"affected_items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(adm.api("POST", "/security/policies", map[string]any{"name": "ops-deny-001", "policy": map[string]any{
		"actions": []string{"agent:read"}, "resources": []string{"agent:id:001"}, "effect": "deny"}}), &created)
	role := adm.find("roles", name)
	adm.api("POST", fmt.Sprintf("/security/roles/%d/policies?policy_ids=%d", role.ID, created.Data.Items[0].ID), nil)
	roles := core.V4Roles()
	var patterns []string
	for _, p := range roles.Indexer.Indices {
		if p.Pattern != "wazuh-states-vulnerabilities-*" {
			patterns = append(patterns, p.Pattern)
		}
	}
	adm.indexer("PUT", "/_plugins/_security/api/roles/"+url.PathEscape(name), map[string]any{
		"cluster_permissions": roles.Indexer.Cluster,
		"index_permissions":   []map[string]any{{"index_patterns": patterns, "allowed_actions": roles.Indexer.Actions}},
	})

	missingOf := func(res liveResult) string {
		var missing []string
		for _, p := range res.Missing {
			missing = append(missing, p.String()+strings.Join(p.Denied, ""))
		}
		return strings.Join(missing, ",")
	}
	const wantMissing = "agent:read on agent:id:*agent:id:001,agent:upgrade on agent:id:*"
	res = testUntil(func(r liveResult) bool { return missingOf(r) == wantMissing })
	missing := strings.Split(missingOf(res), ",")
	if res.OK || strings.Join(missing, ",") != "agent:read on agent:id:*agent:id:001,agent:upgrade on agent:id:*" ||
		strings.Join(res.Unreadable, ",") != "wazuh-states-vulnerabilities-*" {
		t.Errorf("narrowed: ok %v missing %v unreadable %v", res.OK, missing, res.Unreadable)
	}

	// A second setup repairs all three
	if r := setUp(made.ID); !r.OK {
		t.Fatalf("repair: %+v", r)
	}
	if res = testUntil(func(r liveResult) bool { return r.OK }); !res.OK || len(res.Missing) != 0 || len(res.Unreadable) != 0 {
		t.Errorf("after the repair: ok %v missing %v unreadable %v", res.OK, res.Missing, res.Unreadable)
	}
	if adm.find("policies", "ops-deny-001") == nil {
		t.Error("the repair deleted someone else's policy")
	}

	// A second connection whose objects would carry the same names
	var other struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &other)
	if _, err := db.Exec(t.Context(), `UPDATE wazuh_connections SET setup_suffix = ? WHERE id = ?`, c.SetupSuffix, other.ID); err != nil {
		t.Fatal(err)
	}
	if r := setUp(other.ID); r.OK || !r.Collision {
		t.Errorf("a second connection with the same names: %+v", r)
	}

	// Deleting with the admin login removes the connection's objects
	var deleted struct {
		Deleted     string   `json:"deleted"`
		LeftInWazuh []string `json:"left_in_wazuh"`
		Error       string   `json:"error"`
	}
	data(t, a.Do("DELETE", base+"/"+made.ID, string(login)), &deleted)
	if deleted.Deleted != made.ID || len(deleted.LeftInWazuh) != 0 || deleted.Error != "" {
		t.Errorf("delete: %+v", deleted)
	}
	if adm.find("users", name) != nil || adm.find("roles", name) != nil || adm.find("policies", name+"-agents") != nil {
		t.Error("the connection's objects are still in Wazuh")
	}
}
