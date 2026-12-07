package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"strings"
	"sync"
)

// auditRecorder keeps the response audit entries the server hands the
// console.
type auditRecorder struct {
	mu      sync.Mutex
	entries []ResponseAuditEvent
}

func recordAudit(srv *Server) *auditRecorder {
	rec := &auditRecorder{}
	srv.SetResponseAudit(func(e ResponseAuditEvent) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.entries = append(rec.entries, e)
	})
	return rec
}

func (a *auditRecorder) of(action string) []ResponseAuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []ResponseAuditEvent
	for _, e := range a.entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// callResponse calls a response route as role (and in orgID when set).
func callResponse(t *testing.T, srv *Server, method, deviceID, role, orgID string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/api/peers/"+deviceID+"/response", bytes.NewReader(raw))
	req.SetPathValue("id", deviceID)
	ctx := context.WithValue(req.Context(), ctxKeyRole, role)
	ctx = context.WithValue(ctx, ctxKeyUsername, "alice")
	if orgID != "" {
		ctx = context.WithValue(ctx, ctxKeyOrgID, orgID)
	}
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	if method == http.MethodGet {
		srv.requirePermission(auth.PermDeviceView, srv.handleGetPeerResponse)(rec, req)
	} else {
		srv.requireAnyPermission([]string{auth.PermDeviceRespond, auth.PermDeviceIsolate}, srv.handlePostPeerResponse)(rec, req)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Each action needs its permission: an operator takes none, an account
// that may respond can't isolate, and isolation needs its own.
func TestResponseRoutesNeedTheirPermission(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen, CapResponseIsolate)
	audited := recordAudit(d.srv)
	if code, _ := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleOperator, "", map[string]any{"action": "lock_screen"}); code != http.StatusForbidden {
		t.Fatalf("operator lock: %d, want 403", code)
	}
	if err := d.srv.db.SetRolePermission(auth.RoleOperator, auth.PermDeviceRespond, true); err != nil {
		t.Fatal(err)
	}
	if code, _ := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleOperator, "", map[string]any{"action": "isolate"}); code != http.StatusForbidden {
		t.Fatalf("isolate with device.respond only: %d, want 403", code)
	}
	if n := len(audited.of("device_response_requested")); n != 0 {
		t.Fatalf("%d audit entries for refused requests", n)
	}
	code, out := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleOperator, "", map[string]any{"action": "lock_screen"})
	if code != http.StatusAccepted {
		t.Fatalf("lock with device.respond: %d %v", code, out)
	}
	entries := audited.of("device_response_requested")
	if len(entries) != 1 || entries[0].DeviceID != d.id || !strings.Contains(entries[0].Details, "action=lock_screen") || entries[0].Actor != "alice" {
		t.Fatalf("audit entries %+v", entries)
	}
	if code, _ := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleGlobalAdmin, "", map[string]any{"action": "isolate", "duration_minutes": 60}); code != http.StatusAccepted {
		t.Fatalf("global admin isolate: %d", code)
	}
}

// An account bound to an organization acts only on its devices.
func TestResponseRoutesKeepToTheDeviceScope(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen)
	if err := d.srv.db.SetRolePermission(auth.RoleOperator, auth.PermDeviceRespond, true); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if code, _ := callResponse(t, d.srv, method, d.id, auth.RoleOperator, "org-other", map[string]any{"action": "lock_screen"}); code != http.StatusForbidden {
			t.Fatalf("%s from another organization: %d, want 403", method, code)
		}
	}
	if n := len(commandsNamed(t, d.srv.db, d.id, "response.lock_screen")); n != 0 {
		t.Fatalf("%d commands queued from outside the scope", n)
	}
}

// A device without the capability is refused with the capability named,
// and nothing waits for it.
func TestResponseRouteRefusesWhatTheDeviceCantDo(t *testing.T) {
	d := newResponseDevice(t)
	code, out := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleSuperAdmin, "", map[string]any{"action": "isolate"})
	if code != http.StatusConflict || out["error"] != "capability_missing" || out["capability"] != CapResponseIsolate {
		t.Fatalf("isolate without the capability: %d %v", code, out)
	}
	code, out = callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleSuperAdmin, "", map[string]any{"action": "block_sessions"})
	if code != http.StatusAccepted || out["action"].(map[string]any)["status"] != db.ResponseDone {
		t.Fatalf("block of an old client: %d %v, want done at once on the server", code, out)
	}
	_, view := callResponse(t, d.srv, http.MethodGet, d.id, auth.RoleSuperAdmin, "", nil)
	caps := view["capabilities"].(map[string]any)
	if caps["block_sessions"] != "server_only" || caps["isolate"] != false || caps["end_sessions"] != "legacy" {
		t.Fatalf("capabilities %v", caps)
	}
	if st := view["state"].(map[string]any); st["blocked"] != true {
		t.Fatalf("state %v", st)
	}
}

type fakeGuard map[string]string

func (g fakeGuard) ProtectedHosts(context.Context) map[string]string { return g }

// A device on a Wazuh manager's host is isolated only with the override,
// which the audit entry records.
func TestIsolatingAProtectedHostNeedsTheOverride(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	peer, _ := d.srv.db.GetPeer(d.id)
	peer.Hostname = "wazuh-01"
	if err := d.srv.db.UpsertPeer(peer); err != nil {
		t.Fatal(err)
	}
	d.srv.SetResponseGuard(fakeGuard{"wazuh-01.example.com": "wazuh_manager"})
	audited := recordAudit(d.srv)
	code, out := callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleSuperAdmin, "", map[string]any{"action": "isolate"})
	if code != http.StatusConflict || out["error"] != "protected_host" {
		t.Fatalf("isolate a manager's host: %d %v", code, out)
	}
	_, view := callResponse(t, d.srv, http.MethodGet, d.id, auth.RoleSuperAdmin, "", nil)
	if p, _ := view["protected"].([]any); len(p) != 1 || p[0] != "wazuh_manager" {
		t.Fatalf("protected %v", view["protected"])
	}
	code, out = callResponse(t, d.srv, http.MethodPost, d.id, auth.RoleSuperAdmin, "", map[string]any{"action": "isolate", "override_protected": true})
	if code != http.StatusAccepted || out["action"].(map[string]any)["override"] != true {
		t.Fatalf("isolate with the override: %d %v", code, out)
	}
	entries := audited.of("device_response_requested")
	if len(entries) != 1 || !strings.Contains(entries[0].Details, "override_protected=true") {
		t.Fatalf("audit entries %+v", entries)
	}
}

// The end of every action is in the audit log.
func TestResponseEndIsAudited(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen)
	audited := recordAudit(d.srv)
	a, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseLockScreen})
	if err != nil {
		t.Fatal(err)
	}
	cmds := commandsOf(d.beat(t, nil), "response.lock_screen")
	d.answer(t, map[string]any{"id": cmds[0]["id"], "status": "rejected", "result": map[string]any{
		"v": 1, "action_id": a.ActionID, "outcome": "refused", "code": "no_user_session"}})
	entries := audited.of("device_response_finished")
	if len(entries) != 1 || entries[0].DeviceID != d.id || !strings.Contains(entries[0].Details, "status=refused") ||
		!strings.Contains(entries[0].Details, "code=no_user_session") {
		t.Fatalf("audit entries %+v", entries)
	}
}

// A workflow's "Send message" step shows the message on each device that
// can take one, and names the devices that can't.
func TestWorkflowMessageIsShownOnTheDevices(t *testing.T) {
	d := newResponseDevice(t, CapResponseMessage)
	if err := d.srv.db.UpsertPeer(&db.Peer{ID: "OLDPEER1", UUID: "dXVpZA"}); err != nil {
		t.Fatal(err)
	}
	body := `{"dry_run":false,"name":"Patch night","nodes":[
		{"id":"n1","type":"trigger_manual","config":{"targets":"` + d.id + `, OLDPEER1"}},
		{"id":"n2","type":"action_message","label":"Tell users","config":{"message":"Please save your work."}}
		],"connections":[{"from":"n1","to":"n2"}]}`
	d.srv.SetFleetPermission(func(_ context.Context, account, perm string) (bool, error) {
		return account == "alice" && perm == auth.PermDeviceRespond, nil
	})
	status, out := callAs(t, d.srv, Identity{Username: "apikey:console-bridge", Role: auth.RoleAdmin, Actor: "alice"},
		http.MethodPost, "/api/fleet/workflows/draft/execute", body)
	if status != http.StatusOK || !strings.Contains(out, "Tell users: the message is shown on 1 devices") ||
		!strings.Contains(out, "not shown on OLDPEER1") {
		t.Fatalf("run: %d %s", status, out)
	}
	cmds := commandsNamed(t, d.srv.db, d.id, "response.message")
	if len(cmds) != 1 || !strings.Contains(cmds[0].Args, `"title":"Patch night"`) || !strings.Contains(cmds[0].Args, `"text":"Please save your work."`) {
		t.Fatalf("commands %+v", cmds)
	}
	if n := len(commandsNamed(t, d.srv.db, "OLDPEER1", "response.message")); n != 0 {
		t.Fatalf("%d messages for a device that can't show one", n)
	}
}

// A workflow with a "Send message" step is saved only by an account that
// may message devices, and each run shows it only for such an account:
// a workflow saved before the upgrade by one that may not, manual or
// scheduled, doesn't start reaching devices (W78).
func TestWorkflowMessageNeedsDeviceRespond(t *testing.T) {
	d := newResponseDevice(t, CapResponseMessage)
	d.srv.SetFleetPermission(func(_ context.Context, account, perm string) (bool, error) {
		return account == "alice" && perm == auth.PermDeviceRespond, nil
	})
	nodes := `[{"id":"n1","type":"trigger_manual","config":{"targets":"` + d.id + `"}},
		{"id":"n2","type":"action_message","label":"Tell users","config":{"message":"Please save your work."}}]`
	conns := `[{"from":"n1","to":"n2"}]`
	as := func(account string) Identity {
		return Identity{Username: "apikey:console-bridge", Role: auth.RoleAdmin, Actor: account}
	}
	status, out := callAs(t, d.srv, as("bob"), http.MethodPost, "/api/fleet/workflows",
		`{"name":"Patch night","nodes":`+nodes+`,"connections":`+conns+`}`)
	if status != http.StatusForbidden || !strings.Contains(out, "step_permission") {
		t.Fatalf("save by an account that may not message devices: %d %s", status, out)
	}
	if status, out := callAs(t, d.srv, as("alice"), http.MethodPost, "/api/fleet/workflows",
		`{"name":"Patch night","nodes":`+nodes+`,"connections":`+conns+`}`); status != http.StatusCreated {
		t.Fatalf("save by alice: %d %s", status, out)
	}

	// Saved before the upgrade by bob
	wf := &db.FleetWorkflow{Name: "Old patch night", Nodes: nodes, Connections: conns, CreatedBy: "bob"}
	if err := d.srv.db.Fleet().CreateFleetWorkflow(wf); err != nil {
		t.Fatal(err)
	}
	g, err := parseWorkflow(json.RawMessage(wf.Nodes), json.RawMessage(wf.Connections))
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"bob", fleetSchedulePrefix + "bob"} {
		output, _, _ := d.srv.runWorkflow(nil, actor, wf, g, "", false)
		if !strings.Contains(output, "not shown on the devices: bob may not message devices") {
			t.Fatalf("run as %s: %s", actor, output)
		}
	}
	if n := len(commandsNamed(t, d.srv.db, d.id, "response.message")); n != 0 {
		t.Fatalf("%d messages reached the device for an account that may not send them", n)
	}
}
