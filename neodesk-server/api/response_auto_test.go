package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// mayIsolate lets alice isolate and message; bob may message only.
func mayIsolate(srv *Server) {
	srv.SetFleetPermission(func(_ context.Context, account, _, perm string) (bool, error) {
		switch account {
		case "alice":
			return perm == auth.PermDeviceIsolate || perm == auth.PermDeviceRespond, nil
		case "bob":
			return perm == auth.PermDeviceRespond, nil
		}
		return false, nil
	})
}

func fenceOn(srv *Server, perHour, perSource int) {
	srv.SetResponseFence(func() ResponseFence {
		return ResponseFence{AutoIsolate: true, PerHour: perHour, PerSourceHour: perSource}
	})
}

func autoIsolate(d *responseDevice, source string, dry bool) AutoResult {
	return d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseIsolate, Account: "alice", Source: source,
		SourceName: "Brute force on servers", Alert: "alert 42", DryRun: dry})
}

func openIsolations(t *testing.T, d *responseDevice) int {
	t.Helper()
	list, err := d.srv.db.Response().ListResponseActions(d.id, 50)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range list {
		if a.Kind == db.ResponseIsolate {
			n++
		}
	}
	return n
}

// Automatic isolation is off until switched on: nothing is sent, the log
// and the audit entry say why.
func TestAutomaticIsolationIsOffByDefault(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	mayIsolate(d.srv)
	audited := recordAudit(d.srv)
	if res := autoIsolate(d, "rule:7", false); res.Outcome != db.ResponseAutoRefused || !strings.Contains(res.Reason, "switched off") {
		t.Fatalf("with no fence: %+v", res)
	}
	d.srv.SetResponseFence(func() ResponseFence { return ResponseFence{} })
	if res := autoIsolate(d, "rule:7", false); res.Outcome != db.ResponseAutoRefused {
		t.Fatalf("with the fence's defaults: %+v", res)
	}
	if n := openIsolations(t, d); n != 0 {
		t.Fatalf("%d isolations sent while automatic isolation is off", n)
	}
	entries := audited.of("device_response_requested")
	if len(entries) != 2 || !strings.Contains(entries[0].Details, "automatic=rule:7") || !strings.Contains(entries[0].Details, `alert="alert 42"`) ||
		!strings.Contains(entries[0].Details, "as=alice") || entries[0].Actor != "alice" {
		t.Fatalf("audit %+v", entries)
	}
}

// Switched on, an automatic isolation always carries an end, at most 24
// hours away, and its entry names the alert, the source and the account.
func TestAutomaticIsolationAlwaysEnds(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	mayIsolate(d.srv)
	fenceOn(d.srv, 10, 5)
	audited := recordAudit(d.srv)
	res := d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseIsolate, Account: "alice", Source: "rule:7",
		Alert: "alert 42", UntilHours: 500})
	if res.Outcome != db.ResponseAutoIssued {
		t.Fatalf("isolate: %+v", res)
	}
	st, err := d.srv.db.Response().GetResponseState(d.id)
	if err != nil || st == nil || !st.Isolated || st.IsolatedUntil == "" {
		t.Fatalf("state %+v (%v)", st, err)
	}
	until, err := time.Parse(time.RFC3339Nano, st.IsolatedUntil)
	if err != nil || until.After(time.Now().Add(24*time.Hour+time.Minute)) || until.Before(time.Now().Add(23*time.Hour)) {
		t.Fatalf("until %s, want 24 hours from now at most", st.IsolatedUntil)
	}
	entries := audited.of("device_response_requested")
	if len(entries) != 1 || !strings.Contains(entries[0].Details, "action_id="+res.ActionID) || !strings.Contains(entries[0].Details, "until=") {
		t.Fatalf("audit %+v", entries)
	}
}

// The caps: per rule or workflow, and for the installation; the first
// cap hit of the hour raises one alert, and nothing more is isolated.
func TestAutomaticIsolationIsCapped(t *testing.T) {
	for _, c := range []struct {
		name    string
		seed    []string // sources of earlier isolations within the hour
		scope   string
		perHour int
	}{
		{"rule", []string{"rule:7", "rule:7"}, "source", 10},
		{"installation", []string{"rule:1", "workflow:3", "rule:2"}, "installation", 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newResponseDevice(t, CapResponseIsolate)
			mayIsolate(d.srv)
			fenceOn(d.srv, c.perHour, 2)
			var mu sync.Mutex
			var alerts []ResponseCapAlert
			d.srv.SetResponseCapAlert(func(a ResponseCapAlert) { mu.Lock(); alerts = append(alerts, a); mu.Unlock() })
			audited := recordAudit(d.srv)
			for _, src := range c.seed {
				if err := d.srv.db.Response().AddResponseAuto(&db.ResponseAutoEntry{DeviceID: "OTHER", Kind: db.ResponseIsolate,
					Source: src, Outcome: db.ResponseAutoIssued}); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 2; i++ {
				if res := autoIsolate(d, "rule:7", false); res.Outcome != db.ResponseAutoCapped {
					t.Fatalf("isolation %d: %+v", i+1, res)
				}
			}
			if n := openIsolations(t, d); n != 0 {
				t.Fatalf("%d isolations sent over the cap", n)
			}
			if len(alerts) != 1 || alerts[0].Scope != c.scope || alerts[0].Source != "rule:7" || alerts[0].DeviceID != d.id {
				t.Fatalf("cap alerts %+v", alerts)
			}
			if n := len(audited.of("device_response_capped")); n != 2 {
				t.Fatalf("%d cap entries, want 2", n)
			}
			// An older isolation no longer counts
			d2 := newResponseDevice(t, CapResponseIsolate)
			mayIsolate(d2.srv)
			fenceOn(d2.srv, c.perHour, 2)
			for _, src := range c.seed {
				_ = d2.srv.db.Response().AddResponseAuto(&db.ResponseAutoEntry{DeviceID: "OTHER", Kind: db.ResponseIsolate, Source: src,
					Outcome: db.ResponseAutoIssued, CreatedAt: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)})
			}
			if res := autoIsolate(d2, "rule:7", false); res.Outcome != db.ResponseAutoIssued {
				t.Fatalf("after the hour: %+v", res)
			}
		})
	}
}

// A protected host is never isolated automatically, and there is no
// override for it.
func TestAutomaticIsolationNeverTakesAProtectedHost(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	peer, _ := d.srv.db.GetPeer(d.id)
	peer.Hostname = "wazuh-01"
	if err := d.srv.db.UpsertPeer(peer); err != nil {
		t.Fatal(err)
	}
	d.srv.SetResponseGuard(fakeGuard{"wazuh-01.example.com": "wazuh_manager"})
	mayIsolate(d.srv)
	fenceOn(d.srv, 10, 5)
	res := autoIsolate(d, "rule:7", false)
	if res.Outcome != db.ResponseAutoRefused || !strings.Contains(res.Reason, "protected host: wazuh_manager") {
		t.Fatalf("isolate a manager's host: %+v", res)
	}
	if n := openIsolations(t, d); n != 0 {
		t.Fatal("a protected host was isolated")
	}
}

// A dry run records what would happen and sends nothing.
func TestDryRunSendsNothing(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate, CapResponseLockScreen)
	mayIsolate(d.srv)
	fenceOn(d.srv, 10, 5)
	audited := recordAudit(d.srv)
	for _, kind := range []string{db.ResponseIsolate, db.ResponseLockScreen} {
		res := d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: kind, Account: "alice", Source: "workflow:3", DryRun: true})
		if res.Outcome != db.ResponseAutoDryRun {
			t.Fatalf("%s: %+v", kind, res)
		}
	}
	if list, _ := d.srv.db.Response().ListResponseActions(d.id, 50); len(list) != 0 {
		t.Fatalf("a dry run sent %d actions", len(list))
	}
	if n := len(audited.of("device_response_dry_run")); n != 2 {
		t.Fatalf("%d dry-run entries, want 2", n)
	}
	logged, _ := d.srv.db.Response().ListResponseAuto("workflow:3", db.ResponseAutoDryRun, 10)
	if len(logged) != 2 {
		t.Fatalf("log %+v", logged)
	}
	// dry runs don't count towards the cap
	fenceOn(d.srv, 1, 1)
	if res := autoIsolate(d, "workflow:3", false); res.Outcome != db.ResponseAutoIssued {
		t.Fatalf("after two dry runs: %+v", res)
	}
}

// The permission is the account's at each run: bob may not isolate, and
// alice loses the right before the next run.
func TestAutomaticActionNeedsThePermissionAtEachRun(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate, CapResponseLockScreen)
	fenceOn(d.srv, 10, 5)
	mayIsolate(d.srv)
	res := d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseIsolate, Account: "bob", Source: "rule:7"})
	if res.Outcome != db.ResponseAutoRefused || !strings.Contains(res.Reason, "bob may not take this action (device.isolate)") {
		t.Fatalf("bob isolates: %+v", res)
	}
	d.srv.SetFleetPermission(func(context.Context, string, string, string) (bool, error) { return false, nil })
	res = d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseLockScreen, Account: "alice", Source: "rule:7"})
	if res.Outcome != db.ResponseAutoRefused || !strings.Contains(res.Reason, "alice may not take this action (device.respond)") {
		t.Fatalf("alice after losing the right: %+v", res)
	}
	if list, _ := d.srv.db.Response().ListResponseActions(d.id, 50); len(list) != 0 {
		t.Fatalf("%d actions sent without the permission", len(list))
	}
}

// A device that can't take the action is skipped, not failed.
func TestAutomaticActionSkipsADeviceWithoutTheCapability(t *testing.T) {
	d := newResponseDevice(t)
	mayIsolate(d.srv)
	fenceOn(d.srv, 10, 5)
	res := d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseLockScreen, Account: "alice", Source: "workflow:3"})
	if res.Outcome != db.ResponseAutoSkipped || res.Reason != "capability missing: "+CapResponseLockScreen {
		t.Fatalf("%+v", res)
	}
	// An isolation is skipped for the device before the fence is asked
	d.srv.SetResponseFence(nil)
	res = d.srv.RunAutoResponse(AutoResponse{DeviceID: d.id, Kind: db.ResponseIsolate, Account: "alice", Source: "workflow:3"})
	if res.Outcome != db.ResponseAutoSkipped || res.Reason != "capability missing: "+CapResponseIsolate {
		t.Fatalf("isolate: %+v", res)
	}
}

// A workflow's isolate step: saved only by an account that may isolate,
// run on the alert's device through the fence, and its run says what
// happened per device.
func TestWorkflowIsolateStep(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	mayIsolate(d.srv)
	nodes := `[{"id":"t1","type":"trigger_event","config":{"min_severity":"warning"}},
		{"id":"s1","type":"action_isolate","label":"Cut off","config":{"until_hours":"2"}}]`
	conns := `[{"from":"t1","to":"s1"}]`
	as := func(account string) Identity {
		return Identity{Username: "apikey:console-bridge", Role: auth.RoleAdmin, Actor: account}
	}
	status, out := callAs(t, d.srv, as("bob"), http.MethodPost, "/api/fleet/workflows", `{"name":"Contain","nodes":`+nodes+`,"connections":`+conns+`}`)
	if status != http.StatusForbidden || !strings.Contains(out, "device.isolate") {
		t.Fatalf("save by bob: %d %s", status, out)
	}
	if status, out := callAs(t, d.srv, as("alice"), http.MethodPost, "/api/fleet/workflows",
		`{"name":"Contain","nodes":`+strings.Replace(nodes, `"2"`, `"48"`, 1)+`,"connections":`+conns+`}`); status != http.StatusBadRequest {
		t.Fatalf("an isolation of 48 hours: %d %s", status, out)
	}
	status, out = callAs(t, d.srv, as("alice"), http.MethodPost, "/api/fleet/workflows", `{"name":"Contain","nodes":`+nodes+`,"connections":`+conns+`}`)
	if status != http.StatusCreated {
		t.Fatalf("save by alice: %d %s", status, out)
	}
	var saved struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(out), &saved)

	ev := WorkflowEvent{ID: "evt_1", Severity: "critical", DeviceID: d.id}
	if _, err := d.srv.StartEventWorkflows(ev); err != nil {
		t.Fatal(err)
	}
	runs, _ := d.srv.db.Fleet().ListFleetWorkflowRuns(saved.ID, 5)
	if len(runs) != 1 || !strings.Contains(runs[0].Output, "refused on "+d.id+": automatic isolation is switched off") {
		t.Fatalf("run with the fence off: %+v", runs)
	}
	fenceOn(d.srv, 10, 5)
	ev.ID = "evt_2"
	if _, err := d.srv.StartEventWorkflows(ev); err != nil {
		t.Fatal(err)
	}
	runs, _ = d.srv.db.Fleet().ListFleetWorkflowRuns(saved.ID, 5)
	if !strings.Contains(runs[0].Output, "Cut off: sent to 1 device ("+d.id+")") || strings.Contains(runs[0].Output, "Nothing to run") {
		t.Fatalf("run with the fence on: %s", runs[0].Output)
	}
	logged, _ := d.srv.db.Response().ListResponseAuto("workflow:"+strconv.FormatInt(saved.ID, 10), db.ResponseAutoIssued, 5)
	if len(logged) != 1 || logged[0].Account != "alice" || !strings.Contains(logged[0].Alert, d.id) {
		t.Fatalf("log %+v", logged)
	}
	st, _ := d.srv.db.Response().GetResponseState(d.id)
	until, _ := time.Parse(time.RFC3339Nano, st.IsolatedUntil)
	if st == nil || !st.Isolated || until.After(time.Now().Add(2*time.Hour+time.Minute)) {
		t.Fatalf("state %+v", st)
	}
}
