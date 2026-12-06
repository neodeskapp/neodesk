package wazuh_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// packWazuh is a manager whose content API refuses what it is sent: a
// rule file of someone else under the pack's name (foreign), or every
// upload with an XML error in Wazuh's words.
func packWazuh(t *testing.T, foreign bool) *httptest.Server {
	var mu sync.Mutex
	files := map[string]string{}
	if foreign {
		files["/rules/files/0011-neodesk_rules.xml"] = "<group name=\"mine,\"></group>\n"
	}
	recorded := recordedWazuh(t, nil)
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	failed := func(code int, msg string) map[string]any {
		return map[string]any{"data": map[string]any{"affected_items": []any{}, "total_affected_items": 0, "total_failed_items": 1,
			"failed_items": []any{map[string]any{"error": map[string]any{"code": code, "message": msg}, "id": []any{"x"}}}}, "error": 1}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(r.URL.Path, "/files/") && r.Method == http.MethodGet:
			if data, ok := files[r.URL.Path]; ok {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(data))
				return
			}
			code := 1415
			switch {
			case strings.HasPrefix(r.URL.Path, "/decoders/"):
				code = 1503
			case strings.HasPrefix(r.URL.Path, "/lists/"):
				code = 1802
			}
			reply(w, failed(code, "Rules file not found"))
		case strings.Contains(r.URL.Path, "/files/") && r.Method == http.MethodPut:
			reply(w, failed(1113, "XML syntax error: (5107): Syntax error on tag 'bogus' in rule 117000"))
		case strings.Contains(r.URL.Path, "/files/") && r.Method == http.MethodDelete:
			reply(w, failed(1906, "File does not exist"))
		case r.URL.Path == "/manager/configuration":
			// No list of the pack declared: the correlation rules stay out
			reply(w, map[string]any{"data": map[string]any{"affected_items": []any{map[string]any{"ruleset": map[string]any{"list": []string{"etc/lists/audit-keys"}}}},
				"total_affected_items": 1, "failed_items": []any{}}, "error": 0})
		case r.URL.Path == "/manager/configuration/validation":
			reply(w, map[string]any{"data": map[string]any{"affected_items": []any{map[string]any{"name": "manager", "status": "OK"}},
				"total_affected_items": 1, "failed_items": []any{}}, "error": 0})
		case r.URL.Path == "/logtest":
			reply(w, map[string]any{"data": map[string]any{"messages": []string{"INFO: (7202): Session initialized with token 'ab12cd34'"},
				"token": "ab12cd34", "output": map[string]any{"decoder": map[string]any{"name": "json"}}, "codemsg": 0}, "error": 0})
		case strings.HasPrefix(r.URL.Path, "/logtest/sessions/"):
			reply(w, map[string]any{"data": map[string]any{"messages": []string{}}, "error": 0})
		default:
			recorded.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type packRun struct {
	Operation string `json:"operation"`
	Result    string `json:"result"`
	Error     string `json:"error"`
	Stages    []struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
		State   string `json:"state"`
		Code    int    `json:"wazuh_error_code"`
	} `json:"stages"`
	RolledBack bool `json:"rolled_back"`
}

// The pack's routes need server.config. A run that is refused or fails
// answers 200 with its stages and writes its audit entry; Wazuh's own
// words reach the answer, marked, and never the audit log.
func TestThePackRoutes(t *testing.T) {
	w := routetest.New(t, routetest.Options{DB: storetest.Migrated(t)})
	w.Server.Deps().Integrations.UseGuard(&integrations.Guard{AllowLoopback: true})
	for _, role := range []string{"viewer", "operator"} {
		for _, req := range [][2]string{{"GET", base + "/wzc_x/pack"}, {"POST", base + "/wzc_x/pack/install"},
			{"POST", base + "/wzc_x/pack/restart"}, {"POST", base + "/wzc_x/pack/uninstall"}} {
			if res := w.As(role).Do(req[0], req[1], "{}"); res.Status != http.StatusForbidden {
				t.Errorf("%s %s %s: %d", role, req[0], req[1], res.Status)
			}
		}
	}
	a := w.As("admin")
	connect := func(srv *httptest.Server) string {
		body, _ := json.Marshal(map[string]any{"name": "Fernhill", "api_url": srv.URL, "ca_certs": caOf(srv),
			"api_user": "neodesk", "api_password": "Wazuh-Api-s3cr3t."})
		var made view
		data(t, a.Do("POST", base, string(body)), &made)
		return made.ID
	}

	// Someone else's file under the pack's name: refused, nothing written
	id := connect(packWazuh(t, true))
	var run packRun
	data(t, a.Do("POST", base+"/"+id+"/pack/install", "{}"), &run)
	if run.Result != "refused" || run.Operation != "install" {
		t.Fatalf("install: %+v", run)
	}
	// Nothing of NeoDesk's on that manager: the removal has nothing to
	// take, and the foreign file stays
	run = packRun{}
	data(t, a.Do("POST", base+"/"+id+"/pack/uninstall", "{}"), &run)
	if run.Result != "removed" {
		t.Fatalf("uninstall: %+v", run)
	}
	var st struct {
		Shipped struct {
			Version int `json:"version"`
			Checks  int `json:"check_count"`
		} `json:"shipped"`
		Base         int `json:"base_rule_id"`
		ManagerFiles []struct {
			Name, Owner string
		} `json:"manager_files"`
		LastRun *packRun `json:"last_run"`
	}
	data(t, a.Do("GET", base+"/"+id+"/pack?live=true", ""), &st)
	if st.Shipped.Version == 0 || st.Shipped.Checks == 0 || st.Base != 117000 || st.LastRun == nil || st.LastRun.Operation != "uninstall" {
		t.Errorf("status: %+v", st)
	}
	owners := map[string]string{}
	for _, f := range st.ManagerFiles {
		owners[f.Name] = f.Owner
	}
	if owners["0011-neodesk_rules.xml"] != "other" || owners["0011-neodesk_decoders.xml"] != "absent" {
		t.Errorf("manager files: %+v", st.ManagerFiles)
	}

	// An upload Wazuh refuses: failed and undone, Wazuh's error number
	// and none of its words
	id = connect(packWazuh(t, false))
	run = packRun{}
	data(t, a.Do("POST", base+"/"+id+"/pack/install", "{}"), &run)
	code := 0
	for _, s := range run.Stages {
		if s.ID == "upload" && s.State == "failed" {
			code = s.Code
		}
	}
	if run.Result != "failed" || !run.RolledBack || code != 1113 {
		t.Fatalf("install: %+v", run)
	}
	if res := a.Do("GET", base+"/"+id+"/pack", ""); strings.Contains(res.Body, "bogus") {
		t.Error("Wazuh's words are in the status")
	}

	// A restart needs the word and a change that waits for it
	if res := a.Do("POST", base+"/"+id+"/pack/restart", `{"restart_id":"x"}`); res.Status != http.StatusBadRequest || !strings.Contains(res.Body, "invalid_confirm") {
		t.Errorf("no confirmation: %d %s", res.Status, res.Body)
	}
	if res := a.Do("POST", base+"/"+id+"/pack/restart", `{"restart_id":"x","confirm":"restart"}`); res.Status != http.StatusBadRequest || !strings.Contains(res.Body, "invalid_restart_id") {
		t.Errorf("nothing waits: %d %s", res.Status, res.Body)
	}

	rows := strings.Join(w.AuditRows(), "\n")
	for _, want := range []string{"wazuh_pack_install_failed|", "wazuh_pack_uninstalled|", "refused", "the change is undone"} {
		if !strings.Contains(rows, want) {
			t.Errorf("no %q in the audit log:\n%s", want, rows)
		}
	}
	if strings.Contains(rows, "bogus") || strings.Contains(rows, "wazuh_manager_restarted") {
		t.Errorf("the audit log holds Wazuh's words or a restart:\n%s", rows)
	}
}

// A browser that goes away while an install runs: the install finishes
// and its audit entry is written with the person who started it.
func TestADroppedRequestStillAudits(t *testing.T) {
	w := routetest.New(t, routetest.Options{DB: storetest.Migrated(t)})
	w.Server.Deps().Integrations.UseGuard(&integrations.Guard{AllowLoopback: true})
	a := w.As("admin")
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	inner := packWazuh(t, false)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/files/") {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
		inner.Config.Handler.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	body, _ := json.Marshal(map[string]any{"name": "Fernhill", "api_url": srv.URL, "ca_certs": caOf(srv),
		"api_user": "neodesk", "api_password": "Wazuh-Api-s3cr3t."})
	var made view
	data(t, a.Do("POST", base, string(body)), &made)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := a.Copy().TryContext(ctx, "POST", base+"/"+made.ID+"/pack/install", "{}")
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the install never uploaded")
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("the request was not dropped")
	}
	close(release)
	// The run goes on without its request; the status shows it end
	deadline := time.Now().Add(30 * time.Second)
	for {
		var st struct {
			Running *struct{ Operation string } `json:"running"`
			LastRun *packRun                    `json:"last_run"`
		}
		data(t, a.Do("GET", base+"/"+made.ID+"/pack", ""), &st)
		if st.Running == nil && st.LastRun != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the run didn't end")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		if strings.Contains(strings.Join(w.AuditRows(), "\n"), "wazuh_pack_install_failed|") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("no audit entry:\n%s", strings.Join(w.AuditRows(), "\n"))
}
