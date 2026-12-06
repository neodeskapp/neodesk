package wazuh_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

// liveRun is a run of the installer as the routes answer it.
type liveRun struct {
	Operation     string           `json:"operation"`
	Result        string           `json:"result"`
	Version       int              `json:"version"`
	Stages        []core.PackStage `json:"stages"`
	RestartNeeded bool             `json:"restart_needed"`
	RestartID     string           `json:"restart_id"`
	RolledBack    bool             `json:"rolled_back"`
	Failed        bool             `json:"rollback_failed"`
	Error         string           `json:"error"`
	Requests      int              `json:"request_count"`
	Seconds       float64          `json:"duration_seconds"`
}

// states maps "id subject" to a run's stage states, "id subject=state"
// joined for a failure message, without Wazuh's words.
func (r liveRun) states() (map[string]string, string) {
	got := map[string]string{}
	var lines []string
	for _, st := range r.Stages {
		key := st.ID
		if st.Subject != "" {
			key += " " + st.Subject
		}
		got[key] = st.State
		lines = append(lines, key+"="+st.State+": "+st.Message)
	}
	return got, strings.Join(lines, "\n")
}

// adminRules uploads or removes a rule file as Wazuh's admin, as a person
// does on the Wazuh side.
func (a *admin) rawFile(method, path string, data []byte) int {
	a.t.Helper()
	a.api("GET", "/", nil) // signs in
	req, _ := http.NewRequest(method, a.env["WAZUH_API_URL"]+path, bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: no answer", method, path)
	}
	defer res.Body.Close()
	var env struct {
		Error int `json:"error"`
	}
	_ = json.NewDecoder(res.Body).Decode(&env)
	if res.StatusCode != 200 {
		return res.StatusCode
	}
	return env.Error
}

// logtest runs one event through Wazuh's logtest as the admin, in a new
// session, and answers the rule id and level (0, 0 for none).
func (a *admin) logtest(event, format string) (int, int) {
	a.t.Helper()
	var out struct {
		Data struct {
			Token  string `json:"token"`
			Output struct {
				Rule struct {
					ID    string `json:"id"`
					Level int    `json:"level"`
				} `json:"rule"`
			} `json:"output"`
		} `json:"data"`
	}
	_ = json.Unmarshal(a.api("PUT", "/logtest", map[string]string{"event": event, "log_format": format, "location": "neodesk-live-test"}), &out)
	if out.Data.Token != "" {
		a.api("DELETE", "/logtest/sessions/"+out.Data.Token, nil)
	}
	id, _ := strconv.Atoi(out.Data.Output.Rule.ID)
	return id, out.Data.Output.Rule.Level
}

// TestLivePack installs the content pack through NeoDesk's API on a fresh
// Wazuh that up.sh started (CI does for every version of versions.txt),
// with the connection's own narrow user:
//
//   - the install goes through every stage; on 4.13 and later analysisd
//     reloads, before that the run waits and a confirmed restart loads
//     the files; events sent through the manager's logtest then raise
//     the pack's rules;
//   - a second install changes nothing and restarts nothing;
//   - a site rule that hangs on one of the pack's rules makes the removal
//     refuse and leaves the pack working;
//   - a pack whose rules file has a wrong level fails the spot check and
//     the files of before stay loaded and working;
//   - the removal takes the pack's files away.
//
// It logs how long the first install took and how many requests it sent,
// at the default budget of 30 requests a minute.
func TestLivePack(t *testing.T) {
	env := liveWazuh(t)
	v, ok := core.ParseVersion(env["WAZUH_VERSION"])
	if !ok {
		t.Fatalf("WAZUH_VERSION %q", env["WAZUH_VERSION"])
	}
	reload := v.AtLeast(core.V(4, 13, 0))
	w := routetest.New(t, routetest.Options{DB: storetest.Migrated(t)})
	a := w.As("admin")
	adm := newAdmin(t, env)
	body, _ := json.Marshal(map[string]any{"name": "Wazuh " + v.String(), "api_url": env["WAZUH_API_URL"], "ca_certs": env["CA"]})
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
	// The narrow role may take a moment to show after the setup
	time.Sleep(5 * time.Second)
	run := func(op string) liveRun {
		t.Helper()
		var r liveRun
		data(t, a.Do("POST", base+"/"+made.ID+"/pack/"+op, "{}"), &r)
		return r
	}
	restart := func(r liveRun) liveRun {
		t.Helper()
		var done liveRun
		data(t, a.Do("POST", base+"/"+made.ID+"/pack/restart", `{"restart_id":"`+r.RestartID+`","confirm":"restart"}`), &done)
		return done
	}
	p, err := pack.Generate(pack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// A few events through the manager's logtest as the admin: the root
	// rule, a session, a sign-in failure as JSON and as a syslog line
	sample := func(when string) {
		t.Helper()
		adm.token = "" // a restart may have ended the admin's token
		for _, c := range []struct {
			event, format string
			id, level     int
		}{
			{`{"integration":"neodesk","neodesk":{"schema":1,"event":{"type":"session.started","category":"session","action":"session_started"}}}`, "json", 117063, 3},
			{`{"integration":"neodesk","neodesk":{"schema":1}}`, "json", 117000, 0},
			{"Dec  5 10:15:00 desk-01 neodesk: " + `{"integration":"neodesk","neodesk":{"schema":1,"event":{"type":"session.started","category":"session","action":"session_started"}}}`, "syslog", 117063, 3},
		} {
			if id, level := adm.logtest(c.event, c.format); id != c.id || level != c.level {
				t.Errorf("%s: logtest answered rule %d level %d, want %d level %d (%s)", when, id, level, c.id, c.level, c.format)
			}
		}
	}

	// The install, at the default budget: through the service, because it
	// takes longer than the test client waits for an answer (the route's
	// run goes on when its request ends; the status shows it)
	firstRun, err := w.Server.Deps().Wazuh.InstallPack(t.Context(), made.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(firstRun)
	var first liveRun
	_ = json.Unmarshal(raw, &first)
	got, all := first.states()
	want := map[string]string{
		"version": "ok", "read " + pack.DecodersFile: "ok", "read " + pack.RulesFile: "ok", "baseline": "ok", "save": "ok",
		"upload " + pack.DecodersFile: "ok", "upload " + pack.RulesFile: "ok", "validate": "ok", "warnings": "ok", "logtest": "ok",
	}
	if reload {
		want["load"], want["record"] = "ok", "ok"
	} else {
		want["load"] = "waiting"
	}
	for k, s := range want {
		if got[k] != s {
			t.Errorf("install stage %s: %q, want %q", k, got[k], s)
		}
	}
	if len(got) != len(want) {
		t.Errorf("install: %d stages, want %d", len(got), len(want))
	}
	wantResult := "installed"
	if !reload {
		wantResult = "restart_needed"
	}
	if first.Result != wantResult || first.Version != p.Version {
		t.Fatalf("install on %s: %s %q\n%s", v, first.Result, first.Error, all)
	}
	t.Logf("Wazuh %s: install of pack version %d took %.1f s and %d requests at 30 requests a minute", v, p.Version, first.Seconds, first.Requests)

	// The rest at a larger budget, to keep the job short
	data(t, a.Do("PATCH", base+"/"+made.ID, `{"request_budget_count":200}`), nil)
	if !reload {
		// The files are on disk and checked, but the manager runs without
		// them until the confirmed restart
		if id, _ := adm.logtest(`{"integration":"neodesk","neodesk":{"schema":1}}`, "json"); id != 117000 {
			t.Errorf("a new logtest session doesn't read the files on disk: rule %d", id)
		}
		started := time.Now()
		done := restart(first)
		if done.Result != "installed" {
			_, all := done.states()
			t.Fatalf("restart: %s %q\n%s", done.Result, done.Error, all)
		}
		t.Logf("Wazuh %s: the confirmed restart took %.1f s and %d requests", v, time.Since(started).Seconds(), done.Requests)
	}
	sample("after the install")

	// Again: nothing changes, nothing restarts
	again := run("install")
	got, all = again.states()
	if again.Result != "unchanged" || got["load"] != "skipped" || again.RestartNeeded {
		t.Errorf("second install: %s\n%s", again.Result, all)
	}

	// A site rule on one of the pack's rules: the removal refuses
	site := []byte(`<group name="local,">
  <rule id="100100" level="12">
    <if_sid>117575</if_sid>
    <description>NeoDesk live test: a site rule on one of the pack's</description>
  </rule>
</group>
`)
	if e := adm.rawFile("PUT", "/rules/files/zz_neodesk_live_site.xml", site); e != 0 {
		t.Fatalf("site rule upload: %d", e)
	}
	refused := run("uninstall")
	got, all = refused.states()
	if refused.Result != "failed" || !refused.RolledBack || got["warnings"] != "failed" {
		t.Errorf("uninstall with a site rule: %s\n%s", refused.Result, all)
	}
	var codes []int
	for _, st := range refused.Stages {
		for _, wn := range st.Warnings {
			codes = append(codes, wn.Code)
		}
	}
	if fmt.Sprint(codes) != "[7617 7619]" {
		t.Errorf("warnings %v, want 7617 and 7619", codes)
	}
	sample("after the refused removal")
	if e := adm.rawFile("DELETE", "/rules/files/zz_neodesk_live_site.xml", nil); e != 0 {
		t.Fatalf("site rule removal: %d", e)
	}

	// A broken pack: rule 117063 with another level fails the spot check,
	// and the pack of before stays loaded
	w.Server.Deps().Wazuh.SetPackSource(func(base int) (*pack.Pack, error) {
		good, err := pack.Generate(pack.Options{Base: base})
		if err != nil {
			return nil, err
		}
		out := *good
		out.Files = append([]pack.File(nil), good.Files...)
		for i, f := range out.Files {
			if f.Name == pack.RulesFile {
				out.Files[i].Data = bytes.Replace(f.Data, []byte(`<rule id="117063" level="3"`), []byte(`<rule id="117063" level="9"`), 1)
			}
		}
		return &out, nil
	})
	broken := run("install")
	got, all = broken.states()
	if broken.Result != "failed" || !broken.RolledBack || broken.Failed || got["rollback "+pack.RulesFile] != "ok" {
		t.Errorf("broken pack: %s rolled back %v\n%s", broken.Result, broken.RolledBack, all)
	}
	failedCheck := false
	for _, st := range broken.Stages {
		if st.ID == "logtest" && st.State == "failed" && strings.Contains(st.Message, "rule 117063 level 9") {
			failedCheck = true
		}
	}
	if !failedCheck {
		t.Errorf("no failed check names rule 117063 level 9:\n%s", all)
	}
	sample("after the rollback")
	w.Server.Deps().Wazuh.SetPackSource(nil)

	// The removal
	removed := run("uninstall")
	if !reload && removed.Result == "restart_needed" {
		removed = restart(removed)
	}
	if removed.Result != "removed" {
		_, all := removed.states()
		t.Fatalf("uninstall: %s %q\n%s", removed.Result, removed.Error, all)
	}
	if id, _ := adm.logtest(`{"integration":"neodesk","neodesk":{"schema":1}}`, "json"); id >= 117000 && id < 118000 {
		t.Errorf("after the removal logtest still answers rule %d", id)
	}
	var st core.PackStatus
	data(t, a.Do("GET", base+"/"+made.ID+"/pack?live=true", ""), &st)
	if st.Installed != nil || len(st.ManagerFiles) != 2 || st.ManagerFiles[0].Owner != core.OwnerNone {
		t.Errorf("status after the removal: %+v", st)
	}
}
