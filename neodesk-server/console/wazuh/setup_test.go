package wazuh

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// wazuhSecurity is the security API of a fresh Wazuh in memory: the
// policies, roles and users the setup creates, in the shapes the recorded
// answers have, and the indexer's security API.
type wazuhSecurity struct {
	mu       sync.Mutex
	nextID   int
	policies map[string]named
	bodies   map[string]map[string]any
	roles    map[string]named
	users    map[string]named
	indexer  map[string]map[string]any
	// passwords the setup gave the users
	apiPassword string
}

func newWazuhSecurity() *wazuhSecurity {
	return &wazuhSecurity{nextID: 100, policies: map[string]named{}, bodies: map[string]map[string]any{}, roles: map[string]named{},
		users: map[string]named{}, indexer: map[string]map[string]any{}}
}

func items(list any) []byte {
	out, _ := json.Marshal(map[string]any{"data": map[string]any{"affected_items": list, "total_affected_items": 1,
		"total_failed_items": 0, "failed_items": []any{}}, "error": 0})
	return out
}

var idPath = regexp.MustCompile(`^/security/(policies|roles|users)/(\d+)(/policies|/roles)?$`)

func (w *wazuhSecurity) handle(f *fake) func(http.ResponseWriter, *http.Request, []byte) bool {
	return func(rw http.ResponseWriter, r *http.Request, raw []byte) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		ok := func(v any) { f.reply(rw, recorded{Status: 200, Body: items(v)}) }
		list := func(m map[string]named) {
			out := []named{}
			for _, v := range m {
				out = append(out, v)
			}
			ok(out)
		}
		key := r.Method + " " + r.URL.Path
		switch {
		case key == "GET /security/policies":
			list(w.policies)
		case key == "GET /security/roles":
			list(w.roles)
		case key == "GET /security/users":
			list(w.users)
		case key == "POST /security/policies":
			w.nextID++
			name := body["name"].(string)
			w.policies[name] = named{ID: w.nextID, Name: name}
			w.bodies[name] = body["policy"].(map[string]any)
			ok([]named{w.policies[name]})
		case key == "POST /security/roles":
			w.nextID++
			name := body["name"].(string)
			w.roles[name] = named{ID: w.nextID, Name: name}
			ok([]named{w.roles[name]})
		case key == "POST /security/users":
			w.nextID++
			name := body["username"].(string)
			w.users[name] = named{ID: w.nextID, Username: name}
			w.apiPassword = body["password"].(string)
			ok([]named{w.users[name]})
		case idPath.MatchString(r.URL.Path):
			m := idPath.FindStringSubmatch(r.URL.Path)
			var id int
			fmt.Sscan(m[2], &id)
			switch m[1] + m[3] {
			case "policies":
				for name, p := range w.policies {
					if p.ID == id {
						w.bodies[name] = body["policy"].(map[string]any)
					}
				}
			case "roles/policies":
				for name, ro := range w.roles {
					if ro.ID == id {
						for _, pid := range strings.Split(r.URL.Query().Get("policy_ids"), ",") {
							var n int
							fmt.Sscan(pid, &n)
							ro.Policies = append(ro.Policies, n)
						}
						w.roles[name] = ro
					}
				}
			case "users":
				w.apiPassword = body["password"].(string)
			case "users/roles":
				for name, u := range w.users {
					if u.ID == id {
						var n int
						fmt.Sscan(r.URL.Query().Get("role_ids"), &n)
						u.Roles = append(u.Roles, n)
						w.users[name] = u
					}
				}
			}
			ok([]named{{ID: id}})
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/_plugins/_security/api/"):
			path := strings.TrimPrefix(r.URL.Path, "/_plugins/_security/api/")
			status := "OK"
			if w.indexer[path] == nil {
				status = "CREATED"
			}
			w.indexer[path] = body
			f.reply(rw, recorded{Status: 200, Body: json.RawMessage(`{"status":"` + status + `","message":"done"}`)})
		default:
			return false
		}
		return true
	}
}

// The setup creates one policy per resource with exactly the role's
// actions, the role with those policies, the user with the role, and the
// indexer's role, user and mapping; the users' new passwords are sealed
// into the connection. A second run updates what is there.
func TestTheSetupCreatesTheRoleAndUsers(t *testing.T) {
	f := newFake(t)
	sec := newWazuhSecurity()
	f.handle = sec.handle(f)
	s := testService(t, nil)
	c := connect(t, s, f)
	// Two setups take more than the 30 requests a minute of the default
	// budget
	if _, _, err := s.Update(t.Context(), c.ID, Input{Budget: ptr(MaxBudget)}); err != nil {
		t.Fatal(err)
	}
	admin := AdminLogin{APIUser: "wazuh-wui", APIPassword: "admin-Passw0rd.", IndexerUser: "admin", IndexerPassword: "admin-Passw0rd."}
	res, changed, err := s.SetUp(t.Context(), c.ID, admin)
	if err != nil || !res.OK {
		t.Fatalf("setup: %+v %v", res, err)
	}
	if strings.Join(changed, ",") != "api_password,indexer_password" {
		t.Errorf("changed: %v", changed)
	}
	roles := V4Roles()
	if len(sec.policies) != len(roles.API.Policies) {
		t.Fatalf("%d policies", len(sec.policies))
	}
	var policyIDs []int
	for _, pol := range roles.API.Policies {
		got := sec.bodies[pol.Name]
		raw, _ := json.Marshal(got)
		want, _ := json.Marshal(map[string]any{"actions": pol.Actions, "effect": "allow", "resources": pol.Resources})
		if string(raw) != string(want) {
			t.Errorf("policy %s: %s, want %s", pol.Name, raw, want)
		}
		policyIDs = append(policyIDs, sec.policies[pol.Name].ID)
	}
	role := sec.roles["neodesk"]
	if fmt.Sprint(role.Policies) != fmt.Sprint(policyIDs) {
		t.Errorf("role policies %v, want %v", role.Policies, policyIDs)
	}
	if u := sec.users["neodesk"]; len(u.Roles) != 1 || u.Roles[0] != role.ID {
		t.Errorf("user: %+v", u)
	}
	idx := sec.indexer["roles/neodesk_read"]
	raw, _ := json.Marshal(idx["index_permissions"])
	if string(raw) != `[{"allowed_actions":["read"],"index_patterns":["wazuh-alerts-*","wazuh-states-vulnerabilities-*","wazuh-states-inventory-*"]}]` {
		t.Errorf("indexer role: %s", raw)
	}
	if m, _ := json.Marshal(sec.indexer["rolesmapping/neodesk_read"]); string(m) != `{"users":["neodesk"]}` {
		t.Errorf("mapping: %s", m)
	}
	indexerPassword, _ := sec.indexer["internalusers/neodesk"]["password"].(string)
	// The connection holds the new passwords, sealed
	after, _ := s.Connection(t.Context(), c.ID)
	cl := clientOf(t, s, after)
	if cl.creds.apiPassword != sec.apiPassword || cl.creds.indexerPassword != indexerPassword || len(sec.apiPassword) < 36 ||
		strings.Contains(after.APIPasswordSealed, sec.apiPassword) {
		t.Errorf("the connection's passwords: %+v", after)
	}
	// The admin login is kept nowhere
	for _, v := range []string{after.APIUser, after.IndexerUser, after.LastTest} {
		if strings.Contains(v, "admin-Passw0rd.") || v == "wazuh-wui" || v == "admin" {
			t.Errorf("the admin login is kept: %q", v)
		}
	}

	first := sec.apiPassword
	res, _, err = s.SetUp(t.Context(), c.ID, admin)
	if err != nil || !res.OK || len(sec.policies) != len(roles.API.Policies) || len(sec.roles) != 1 || len(sec.users) != 1 || sec.apiPassword == first {
		t.Errorf("second run: %+v %v", res, err)
	}
	for _, st := range res.Steps {
		if st.Done == "created" && st.Target == TargetAPI {
			t.Errorf("second run created %s", st.What)
		}
	}
}

// A role with an action this Wazuh does not know is refused before
// anything is created; Wazuh itself would store it without a word. And
// NeoDesk's users are never the admin or a stock user.
func TestTheSetupRefusesWhatWouldBreakWazuh(t *testing.T) {
	f := newFake(t)
	sec := newWazuhSecurity()
	f.handle = sec.handle(f)
	var actions struct {
		Data  map[string]json.RawMessage `json:"data"`
		Error int                        `json:"error"`
	}
	_ = json.Unmarshal(load(t, "actions").Body, &actions)
	delete(actions.Data, "cluster:restart")
	short, _ := json.Marshal(actions)
	inner := f.handle
	f.handle = func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path == "/security/actions" {
			f.reply(w, recorded{Status: 200, Body: short})
			return true
		}
		return inner(w, r, body)
	}
	s := testService(t, nil)
	c := connect(t, s, f)
	res, changed, err := s.SetUp(t.Context(), c.ID, AdminLogin{APIUser: "wazuh-wui", APIPassword: "pw"})
	if err != nil || res.OK || !strings.Contains(res.Error, "this Wazuh does not know cluster:restart on node:id:*") || len(changed) != 0 {
		t.Errorf("unknown action: %+v %v %v", res, changed, err)
	}
	if len(sec.policies) != 0 || len(sec.users) != 0 {
		t.Errorf("created after the refusal: %v %v", sec.policies, sec.users)
	}

	for _, tc := range []struct {
		user  Input
		admin AdminLogin
		field string
	}{
		{Input{APIUser: ptr("wazuh-wui")}, AdminLogin{APIUser: "wazuh", APIPassword: "pw"}, "api_user"},
		{Input{APIUser: ptr("ops")}, AdminLogin{APIUser: "ops", APIPassword: "pw"}, "api_user"},
		{Input{IndexerUser: ptr("admin")}, AdminLogin{IndexerUser: "admin", IndexerPassword: "pw"}, "indexer_user"},
		{Input{}, AdminLogin{}, "api_user"},
		{Input{}, AdminLogin{APIUser: "wazuh-wui"}, "api_password"},
	} {
		c, err := s.Create(t.Context(), Input{Name: ptr("x"), APIURL: ptr(f.srv.URL), IndexerURL: ptr(f.srv.URL), APIUser: tc.user.APIUser,
			IndexerUser: tc.user.IndexerUser, CACerts: ptr(f.caPEM())}, "test")
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = s.SetUp(t.Context(), c.ID, tc.admin)
		if bad, ok := IsInvalid(err); !ok || bad.Field != tc.field {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if len(sec.users) != 0 {
		t.Errorf("a refused setup created users: %v", sec.users)
	}
}
