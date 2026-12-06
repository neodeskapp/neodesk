//go:build wazuhtesthooks

package wazuh_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"
)

// The live test's own files beside the pack's: a list and a rule file
// that uses it, as the correlation rules bring them.
const (
	liveList  = "neodesk-live-list"
	liveRules = "0012-neodesk_live.xml"
)

// livePack is the shipped pack with the test's list and rule file; edit
// changes the pack's rules file (for the broken pack).
func livePack(edit func([]byte) []byte) func(int) (*pack.Pack, error) {
	return func(base int) (*pack.Pack, error) {
		p, err := pack.Generate(pack.Options{Base: base})
		if err != nil {
			return nil, err
		}
		out := *p
		out.Files = append([]pack.File(nil), p.Files...)
		for i, f := range out.Files {
			if f.Name == pack.RulesFile && edit != nil {
				out.Files[i].Data = edit(append([]byte(nil), f.Data...))
			}
		}
		rule := fmt.Sprintf(`<group name="neodesk,">
  <rule id="%d" level="10">
    <if_sid>%d</if_sid>
    <list field="neodesk.server.name" lookup="match_key">etc/lists/%s</list>
    <description>NeoDesk: live test rule on a list</description>
  </rule>
</group>
`, base+990, base, liveList)
		out.Files = append(out.Files,
			pack.File{Name: liveList, Kind: "list", Dir: "etc/lists", Data: []byte("neodesk-live-placeholder:\n")},
			pack.File{Name: liveRules, Kind: "correlation", Dir: "etc/rules", Data: []byte(pack.Marker + "\n" + rule)})
		return &out, nil
	}
}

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
	Conflicts     []string         `json:"conflicts"`
	Error         string           `json:"error"`
	Requests      int              `json:"request_count"`
	Seconds       float64          `json:"duration_seconds"`
	AuditError    string           `json:"audit_error"`
}

// stages is "id subject" to state, and the stages that came twice.
func (r liveRun) stages() (map[string]string, []string) {
	got := map[string]string{}
	var twice []string
	for _, st := range r.Stages {
		key := st.ID
		if st.Subject != "" {
			key += " " + st.Subject
		}
		if _, dup := got[key]; dup {
			twice = append(twice, key)
		}
		got[key] = st.State
	}
	return got, twice
}

// lines is the stages for a failure message: NeoDesk's words only.
func (r liveRun) lines() string {
	var out []string
	for _, st := range r.Stages {
		out = append(out, fmt.Sprintf("  %s %s %s: %s", st.ID, st.Subject, st.State, st.Message))
	}
	return strings.Join(out, "\n")
}

// expect holds a run to exactly the stages of want, and to no stage
// twice; failed logtest checks with a subject may come on top when
// extraChecks.
func expect(t *testing.T, what string, r liveRun, result string, want map[string]string, extraChecks bool) {
	t.Helper()
	got, twice := r.stages()
	var diff []string
	for _, k := range twice {
		diff = append(diff, k+": twice")
	}
	for k, v := range want {
		if got[k] != v {
			diff = append(diff, fmt.Sprintf("%s: %q, want %q", k, got[k], v))
		}
	}
	for k, v := range got {
		if _, ok := want[k]; ok {
			continue
		}
		if extraChecks && strings.HasPrefix(k, "logtest [") && v == core.StateFailed {
			continue
		}
		diff = append(diff, fmt.Sprintf("%s: %q, not expected", k, v))
	}
	sort.Strings(diff)
	if r.Result != result || len(diff) > 0 {
		t.Fatalf("%s: result %s, want %s; %s\n%s\nstages:\n%s", what, r.Result, result, r.Error, strings.Join(diff, "\n"), r.lines())
	}
}

// rawFile uploads or removes a rule file as Wazuh's admin, as a person
// does on the Wazuh side, and answers Wazuh's error number (0 for none).
func (a *admin) rawFile(method, path string, data []byte) int {
	a.t.Helper()
	a.api("GET", "/", nil) // signs in
	req, _ := http.NewRequest(method, a.env["WAZUH_API_URL"]+path, bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: no answer", method, strings.SplitN(path, "?", 2)[0])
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

// present reports whether the manager has a content file, as its admin
// reads it.
func (a *admin) present(kind, name string) bool {
	a.t.Helper()
	a.api("GET", "/", nil)
	q := "?raw=true"
	switch kind {
	case "rules":
		q += "&relative_dirname=etc/rules"
	case "decoders":
		q += "&relative_dirname=etc/decoders"
	}
	req, _ := http.NewRequest("GET", a.env["WAZUH_API_URL"]+"/"+kind+"/files/"+name+q, nil)
	req.Header.Set("Authorization", "Bearer "+a.token)
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatalf("GET %s: no answer", name)
	}
	defer res.Body.Close()
	return res.StatusCode == 200 && !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json")
}

// logtest runs one event through Wazuh's logtest as the admin, in a new
// session, and answers the rule id and level (0, 0 for none). The
// session's token stays in this function.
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

// declare puts <list> lines into the <ruleset> section of the manager's
// ossec.conf inside the container, as an admin does by hand; remove takes
// them out again.
func declare(t *testing.T, env map[string]string, lists []string, remove bool) {
	t.Helper()
	container := env["WAZUH_MANAGER_CONTAINER"]
	if container == "" {
		t.Fatal("the fixture names no manager container (WAZUH_MANAGER_CONTAINER)")
	}
	for _, l := range lists {
		script := `0,/<\/ruleset>/s//  <list>etc\/lists\/` + l + `<\/list>\n  <\/ruleset>/`
		if remove {
			script = `/<list>etc\/lists\/` + l + `<\/list>/d`
		}
		if out, err := exec.Command("docker", "exec", container, "sed", "-i", script, "/var/ossec/etc/ossec.conf").CombinedOutput(); err != nil {
			t.Fatalf("editing ossec.conf in the container: %v (%d bytes of output)", err, len(out))
		}
	}
}

// reset takes every file of the pack and every list line of NeoDesk's out
// of the manager inside the container and restarts it, as an admin
// would: the tests before this one (the event delivery of
// TestLiveConnection) install the pack with install.sh.
func reset(t *testing.T, env map[string]string, adm *admin) {
	t.Helper()
	script := `cd /var/ossec/etc && rm -f rules/0011-neodesk_rules.xml rules/0012-neodesk_*.xml decoders/0011-neodesk_decoders.xml lists/neodesk-* && sed -i '/etc\/lists\/neodesk-/d' ossec.conf`
	if out, err := exec.Command("docker", "exec", env["WAZUH_MANAGER_CONTAINER"], "sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("clearing the manager: %v (%d bytes of output)", err, len(out))
	}
	adm.api("PUT", "/manager/restart", nil)
	deadline := time.Now().Add(3 * time.Minute)
	time.Sleep(10 * time.Second)
	for {
		adm.token = ""
		req, _ := http.NewRequest("POST", env["WAZUH_API_URL"]+"/security/user/authenticate", nil)
		req.SetBasicAuth(env["WAZUH_API_ADMIN_USER"], env["WAZUH_API_ADMIN_PASSWORD"])
		if res, err := adm.http.Do(req); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the manager didn't come back after the reset")
		}
		time.Sleep(5 * time.Second)
	}
}

// packLayout is the files of the test's pack by what an install does with
// them: the lists, the rule files that use lists and the lists they use,
// and the rest.
type packLayout struct {
	all, lists, plain, needy, used []string
}

var listRef = regexp.MustCompile(`etc/lists/([A-Za-z0-9_.-]+)`)

func layoutOf(t *testing.T) packLayout {
	t.Helper()
	p, err := livePack(nil)(117000)
	if err != nil {
		t.Fatal(err)
	}
	var l packLayout
	used := map[string]bool{}
	for _, f := range p.Files {
		switch f.Dir {
		case "":
			continue
		case "etc/lists":
			l.lists = append(l.lists, f.Name)
		case "etc/rules":
			refs := listRef.FindAllStringSubmatch(string(f.Data), -1)
			if len(refs) == 0 {
				l.plain = append(l.plain, f.Name)
				break
			}
			l.needy = append(l.needy, f.Name)
			for _, r := range refs {
				used[r[1]] = true
			}
		default:
			l.plain = append(l.plain, f.Name)
		}
		l.all = append(l.all, f.Name)
	}
	for n := range used {
		l.used = append(l.used, n)
	}
	sort.Strings(l.used)
	return l
}

func (l packLayout) unused() []string {
	var out []string
	for _, n := range l.lists {
		if !slices.Contains(l.used, n) {
			out = append(out, n)
		}
	}
	return out
}

// TestLivePack installs the content pack through NeoDesk's API on a fresh
// Wazuh that up.sh started (CI does for every version of versions.txt),
// with the connection's own narrow user, and holds each run to exactly
// its stages:
//
//   - the first install is partial: the test's rule file uses a list the
//     manager doesn't declare; the list goes up, the rule file stays out,
//     the stage names the line to add (before 4.13 a confirmed restart
//     loads the rest);
//   - a second install changes nothing and restarts nothing;
//   - after the test declares the list inside the container, the next
//     install completes the pack;
//   - an install whose request the client drops still ends, with its
//     audit entry;
//   - a site rule on one of the pack's rules makes the removal refuse and
//     undo itself, and the pack keeps working;
//   - a pack whose rules file has a wrong level fails the spot check, is
//     undone, and the pack of before keeps working;
//   - the removal takes every file NeoDesk wrote away, the list only once
//     the test took its line out of the configuration.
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
	lay := layoutOf(t)
	adm := newAdmin(t, env)
	reset(t, env, adm)
	w := routetest.New(t, routetest.Options{DB: storetest.Migrated(t)})
	svc := w.Server.Deps().Wazuh
	// The test's pack, and the role naming its files, before the setup
	svc.SetPackSource(livePack(nil))
	t.Cleanup(func() { svc.SetPackSource(nil) })
	a := w.As("admin")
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
		if r.AuditError != "" {
			t.Errorf("%s: %s", op, r.AuditError)
		}
		return r
	}
	restart := func(r liveRun) liveRun {
		t.Helper()
		var done liveRun
		data(t, a.Do("POST", base+"/"+made.ID+"/pack/restart", `{"restart_id":"`+r.RestartID+`","confirm":"restart"}`), &done)
		return done
	}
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
	set := func(want map[string]string, prefix, state string, names ...[]string) {
		for _, list := range names {
			for _, n := range list {
				want[prefix+" "+n] = state
			}
		}
	}
	// load sets the stages of the end of a change by version
	load := func(want map[string]string, done string) string {
		if reload {
			want["load"], want["record"] = "ok", "ok"
			return done
		}
		want["load"] = "waiting"
		return "restart_needed"
	}
	restarted := func(what string, r liveRun, files []string, result string, checks bool) {
		t.Helper()
		done := restart(r)
		want := map[string]string{"validate": "ok", "restart": "ok", "back": "ok", "record": "ok"}
		set(want, "read", "ok", files)
		if checks {
			want["warnings"], want["logtest"] = "ok", "ok"
		}
		expect(t, what+", the confirmed restart", done, result, want, false)
		t.Logf("Wazuh %s: %s: the confirmed restart took %.1f s and %d requests", v, what, done.Seconds, done.Requests)
	}

	// 1. The first install, at the default budget, through the service: it
	// takes longer than the test client waits for an answer. The rule
	// files that use lists stay out: the manager declares none of them
	firstRun, err := svc.InstallPack(t.Context(), made.ID, "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(firstRun)
	var first liveRun
	_ = json.Unmarshal(raw, &first)
	want := map[string]string{"version": "ok", "declare": "waiting", "baseline": "ok", "read_back": "ok", "validate": "ok", "warnings": "ok", "logtest": "ok"}
	set(want, "read", "ok", lay.all)
	set(want, "upload", "ok", lay.plain, lay.lists)
	result := load(want, "partial")
	expect(t, "the first install", first, result, want, false)
	for _, l := range lay.used {
		if !strings.Contains(first.lines(), "<list>etc/lists/"+l+"</list>") {
			t.Errorf("the declare stage doesn't name %s", l)
		}
	}
	t.Logf("Wazuh %s: install of pack version %d took %.1f s and %d requests at 30 requests a minute", v, first.Version, first.Seconds, first.Requests)
	data(t, a.Do("PATCH", base+"/"+made.ID, `{"request_budget_count":200}`), nil)
	if !reload {
		restarted("the first install", first, append(append([]string(nil), lay.plain...), lay.lists...), "partial", true)
	}
	for _, f := range lay.needy {
		if adm.present("rules", f) {
			t.Errorf("%s went up although its lists are not declared", f)
		}
	}
	sample("after the first install")

	// 2. Again: nothing changes, nothing restarts
	want = map[string]string{"version": "ok", "declare": "waiting", "baseline": "ok", "warnings": "ok", "logtest": "ok", "load": "skipped", "record": "ok"}
	set(want, "read", "ok", lay.all)
	set(want, "upload", "skipped", lay.plain, lay.lists)
	expect(t, "the second install", run("install"), "partial", want, false)

	// 3. The admin declares the lists; the next install completes the pack
	declare(t, env, lay.used, false)
	t.Cleanup(func() { declare(t, env, lay.used, true) })
	want = map[string]string{"version": "ok", "declare": "ok", "baseline": "ok", "read_back": "ok", "validate": "ok", "warnings": "ok", "logtest": "ok"}
	set(want, "read", "ok", lay.all)
	set(want, "upload", "skipped", lay.plain, lay.lists)
	set(want, "upload", "ok", lay.needy)
	result = load(want, "installed")
	completed := run("install")
	expect(t, "the install after the declaration", completed, result, want, false)
	if !reload {
		restarted("the completing install", completed, lay.needy, "installed", true)
	}
	for _, f := range lay.needy {
		if !adm.present("rules", f) {
			t.Errorf("%s is not there", f)
		}
	}

	// 4. A dropped request: the run ends without it, with its audit entry
	before := strings.Count(strings.Join(w.AuditRows(), "\n"), "wazuh_pack_installed|")
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	_, err = a.Copy().TryContext(ctx, "POST", base+"/"+made.ID+"/pack/install", "{}")
	cancel()
	if err == nil {
		t.Log("the install answered before the client dropped it")
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var st struct {
			Running *struct{ Operation, Stage string } `json:"running"`
		}
		data(t, a.Do("GET", base+"/"+made.ID+"/pack", ""), &st)
		if st.Running == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the dropped install didn't end")
		}
		time.Sleep(time.Second)
	}
	for strings.Count(strings.Join(w.AuditRows(), "\n"), "wazuh_pack_installed|") == before {
		if time.Now().After(deadline) {
			t.Fatal("the dropped install wrote no audit entry")
		}
		time.Sleep(200 * time.Millisecond)
	}

	// 5. A site rule on one of the pack's rules: the removal refuses. The
	// declared lists stay in any case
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
	want = map[string]string{"version": "ok", "baseline": "ok", "validate": "ok", "warnings": "failed", "rollback_load": "skipped"}
	set(want, "read", "ok", lay.all)
	set(want, "declare", "warning", lay.used)
	set(want, "remove", "ok", lay.plain, lay.needy, lay.unused())
	set(want, "rollback", "ok", lay.plain, lay.needy, lay.unused())
	expect(t, "the removal under a site rule", refused, "failed", want, false)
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

	// 6. A broken pack: rule 117063 with another level fails the check and
	// the change is undone
	svc.SetPackSource(livePack(func(b []byte) []byte {
		return bytes.Replace(b, []byte(`<rule id="117063" level="3"`), []byte(`<rule id="117063" level="9"`), 1)
	}))
	broken := run("install")
	want = map[string]string{"version": "ok", "declare": "ok", "baseline": "ok", "read_back": "ok", "validate": "ok", "warnings": "ok",
		"upload " + pack.RulesFile: "ok", "rollback " + pack.RulesFile: "ok", "rollback_load": "skipped"}
	set(want, "read", "ok", lay.all)
	for _, f := range lay.all {
		if f != pack.RulesFile {
			want["upload "+f] = "skipped"
		}
	}
	expect(t, "the broken pack", broken, "failed", want, true)
	if !broken.RolledBack || broken.Failed || !strings.Contains(broken.lines(), "rule 117063 level 9") {
		t.Errorf("broken pack: rolled back %v, failed %v\n%s", broken.RolledBack, broken.Failed, broken.lines())
	}
	sample("after the rollback")
	svc.SetPackSource(livePack(nil))

	// 7. The removal: every file NeoDesk wrote goes, the declared lists
	// only once the admin took their lines out
	removed := run("uninstall")
	want = map[string]string{"version": "ok", "baseline": "ok", "validate": "ok", "warnings": "ok"}
	set(want, "read", "ok", lay.all)
	set(want, "declare", "warning", lay.used)
	set(want, "remove", "ok", lay.plain, lay.needy, lay.unused())
	result = load(want, "removed")
	expect(t, "the removal", removed, result, want, false)
	if !reload {
		restarted("the removal", removed, append(append(append([]string(nil), lay.plain...), lay.needy...), lay.unused()...), "removed", false)
	}
	for _, l := range lay.used {
		if !adm.present("lists", l) {
			t.Errorf("the declared list %s went", l)
		}
	}
	declare(t, env, lay.used, true)
	last := run("uninstall")
	want = map[string]string{"version": "ok", "baseline": "ok", "validate": "ok", "warnings": "ok"}
	set(want, "read", "ok", lay.used)
	set(want, "remove", "ok", lay.used)
	result = load(want, "removed")
	expect(t, "the removal of the lists", last, result, want, false)
	if !reload {
		restarted("the removal of the lists", last, lay.used, "removed", false)
	}
	for _, f := range lay.all {
		kind := "rules"
		switch {
		case f == pack.DecodersFile:
			kind = "decoders"
		case slices.Contains(lay.lists, f):
			kind = "lists"
		}
		if adm.present(kind, f) {
			t.Errorf("%s is still on the manager", f)
		}
	}
	if id, _ := adm.logtest(`{"integration":"neodesk","neodesk":{"schema":1}}`, "json"); id >= 117000 && id < 118000 {
		t.Errorf("after the removal logtest still answers rule %d", id)
	}
}
