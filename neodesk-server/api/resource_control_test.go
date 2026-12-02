package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
)

// Every resource control route asks server.config, as the console's
// routes in front of them do (#384).
func TestResourceControlRoutesNeedServerConfig(t *testing.T) {
	n := 0
	for pattern, g := range routeTable(t) {
		if !strings.Contains(pattern, "/resources") && !strings.Contains(pattern, "/resource-policy") || strings.Contains(pattern, "/fleet/") {
			continue
		}
		n++
		if len(g.permissions) != 1 || g.permissions[0] != auth.PermServerConfig {
			t.Errorf("%s asks %v, want server.config", pattern, g.permissions)
		}
		if strings.Contains(pattern, "{id}") && !g.has("scopedDevice") {
			t.Errorf("%s does not check the device scope", pattern)
		}
	}
	if n != 6 {
		t.Errorf("%d resource control routes, want 6", n)
	}

	srv, _ := newInternalServer(t, nil)
	viewer := Identity{Username: "watcher", Role: auth.RoleViewer}
	for _, call := range [][3]string{
		{http.MethodGet, "/api/devices/PEERAAA1/resources", ""},
		{http.MethodPost, "/api/devices/PEERAAA1/resources/usb", `{"storage_policy":"blocked"}`},
		{http.MethodDelete, "/api/devices/PEERAAA1/resources/usb", ""},
		{http.MethodGet, "/api/org/default/resource-policy", ""},
		{http.MethodPut, "/api/org/default/resource-policy", `{}`},
		{http.MethodGet, "/api/org/default/resource-policy/compliance", ""},
	} {
		if status, body := callAs(t, srv, viewer, call[0], call[1], call[2]); status != http.StatusForbidden {
			t.Errorf("%s %s as a viewer: %d %s, want 403", call[0], call[1], status, body)
		}
	}
}

// A device's rules are saved per kind with the values that allow
// everything for the fields left out, read back over the default's,
// and a device fetches the same (#384).
func TestDeviceResourceRules(t *testing.T) {
	srv, _ := newInternalServer(t, nil)

	status, body := asConsole(t, srv, http.MethodGet, "/api/devices/PEERAAA1/resources", "")
	if status != http.StatusOK || body != `{"device_id":"PEERAAA1","policy":null,"sources":{},"updated_at":""}` {
		t.Fatalf("before any rule: %d %s", status, body)
	}

	status, body = asConsole(t, srv, http.MethodPost, "/api/devices/PEERAAA1/resources/usb",
		`{"storage_policy":"whitelist","whitelist":[" 0781:5583 ","046D:C52B","","0781:5583"]}`)
	if status != http.StatusOK {
		t.Fatalf("save usb: %d %s", status, body)
	}
	if got := decode(t, body); got["kind"] != "usb" || got["success"] != true {
		t.Errorf("save usb answered %s", body)
	}
	status, body = asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy",
		`{"usb":{"storage_policy":"blocked"},"optical":{"policy":"blocked","audit_log":false},"quotas":null}`)
	if status != http.StatusOK {
		t.Fatalf("save the default: %d %s", status, body)
	}

	status, body = asConsole(t, srv, http.MethodGet, "/api/devices/PEERAAA1/resources", "")
	if status != http.StatusOK {
		t.Fatalf("read: %d %s", status, body)
	}
	var got struct {
		DeviceID string                     `json:"device_id"`
		Policy   map[string]json.RawMessage `json:"policy"`
		Sources  map[string]string          `json:"sources"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if want := `{"storage_policy":"whitelist","whitelist":["0781:5583","046d:c52b"],"audit_log":true}`; string(got.Policy["usb"]) != want {
		t.Errorf("usb is %s, want the device's own %s", got.Policy["usb"], want)
	}
	if want := `{"policy":"blocked","audit_log":false}`; string(got.Policy["optical"]) != want {
		t.Errorf("optical is %s, want the default's %s", got.Policy["optical"], want)
	}
	if len(got.Policy) != 2 || got.Sources["usb"] != "device" || got.Sources["optical"] != "default" {
		t.Errorf("policy %v sources %v, want usb of the device and optical of the default", got.Policy, got.Sources)
	}

	// Another device follows the default alone
	_, body = asConsole(t, srv, http.MethodGet, "/api/devices/PEERBBB2/resources", "")
	if !strings.Contains(body, `"usb":{"storage_policy":"blocked","whitelist":[],"audit_log":true}`) || !strings.Contains(body, `"usb":"default"`) {
		t.Errorf("a device without rules of its own: %s", body)
	}
}

// What the routes refuse (#384).
func TestDeviceResourceRulesRefuse(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	for _, c := range []struct {
		path, body string
		status     int
		error      string
	}{
		{"/api/devices/PEERAAA1/resources/usb", `{"mode":"allowlist"}`, 400, "usb: unknown field \"mode\""},
		{"/api/devices/PEERAAA1/resources/usb", `{"storage_policy":"sometimes"}`, 400, "usb: storage_policy must be allowed, blocked or whitelist"},
		{"/api/devices/PEERAAA1/resources/usb", `{"whitelist":["usb stick"]}`, 400, "usb: whitelist: \"usb stick\" is not a valid entry"},
		{"/api/devices/PEERAAA1/resources/usb", `["a"]`, 400, "usb: the rule needs a JSON object"},
		{"/api/devices/PEERAAA1/resources/usb", `{"storage_policy":`, 400, "usb: the rule is not valid JSON"},
		{"/api/devices/PEERAAA1/resources/optical", `{"policy":"blocked","audit_log":"yes"}`, 400, "optical: audit_log has the wrong type"},
		{"/api/devices/PEERAAA1/resources/monitors", `{"max_count":40}`, 400, "monitors: max_count must be from 0 to 16"},
		{"/api/devices/PEERAAA1/resources/monitors", `{"resolution":"800x600"}`, 400, "monitors: resolution must be one of any, 1920x1080, 2560x1440, 3840x2160"},
		{"/api/devices/PEERAAA1/resources/monitors", `{"power_schedule":"at night"}`, 400, "monitors: power_schedule must be empty or off:HH:MM-HH:MM"},
		{"/api/devices/PEERAAA1/resources/disks", `{"hidden_partitions":["D:\u0007"]}`, 400, "disks: hidden_partitions: \"D:\\a\" is not a valid entry"},
		{"/api/devices/PEERAAA1/resources/quotas", `{"cpu_limit":150}`, 400, "quotas: cpu_limit must be from 1 to 100"},
		{"/api/devices/PEERAAA1/resources/quotas", `{"bandwidth_limit":-1}`, 400, "quotas: bandwidth_limit must be from 0 to 100000"},
		{"/api/devices/PEERAAA1/resources/printers", `{}`, 404, "Unknown kind of rule"},
		{"/api/devices/NOSUCH01/resources/usb", `{}`, 404, "Device not found"},
	} {
		status, body := asConsole(t, srv, http.MethodPost, c.path, c.body)
		if status != c.status || decode(t, body)["error"] != c.error {
			t.Errorf("POST %s %s: %d %s, want %d %q", c.path, c.body, status, body, c.status, c.error)
		}
	}
	if status, body := asConsole(t, srv, http.MethodGet, "/api/devices/NOSUCH01/resources", ""); status != http.StatusNotFound {
		t.Errorf("an unknown device's rules: %d %s, want 404", status, body)
	}
	if status, body := asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{"usb":{},"printers":{}}`); status != http.StatusBadRequest || decode(t, body)["error"] != "Unknown kind of rule printers" {
		t.Errorf("a default with an unknown kind: %d %s, want 400", status, body)
	}
	if status, body := asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `[]`); status != http.StatusBadRequest {
		t.Errorf("a default that is no object: %d %s, want 400", status, body)
	}
	if list, err := database.ListResourcePolicies(); err != nil || len(list) != 0 {
		t.Errorf("a refused call stored %d rules (%v)", len(list), err)
	}
}

// The default is replaced as a whole, and a kind left out or null goes
// (#384).
func TestDefaultResourceRules(t *testing.T) {
	srv, _ := newInternalServer(t, nil)
	if status, body := asConsole(t, srv, http.MethodGet, "/api/org/default/resource-policy", ""); status != http.StatusOK || body != `{"policy":null,"updated_at":""}` {
		t.Fatalf("before any default: %d %s", status, body)
	}
	asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{"usb":{"storage_policy":"blocked"},"disks":{"readonly":true}}`)
	status, body := asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{"disks":{"readonly":true},"usb":null}`)
	if status != http.StatusOK {
		t.Fatalf("replace: %d %s", status, body)
	}
	_, body = asConsole(t, srv, http.MethodGet, "/api/org/default/resource-policy", "")
	var got struct {
		Policy map[string]json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Policy) != 1 || string(got.Policy["disks"]) != `{"readonly":true,"encryption_required":false,"smart_monitoring":false,"hidden_partitions":[]}` {
		t.Errorf("after a replace: %s", body)
	}
	asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{}`)
	if _, body := asConsole(t, srv, http.MethodGet, "/api/org/default/resource-policy", ""); !strings.HasPrefix(body, `{"policy":null`) {
		t.Errorf("after an empty default: %s", body)
	}
}

// The summary counts the devices with a rule that limits something,
// their own or the default's, per kind; a rule that allows everything
// limits nothing (#384).
func TestResourceCompliance(t *testing.T) {
	srv, _ := fleetServer(t)
	compliance := func() map[string]any {
		t.Helper()
		status, body := asConsole(t, srv, http.MethodGet, "/api/org/default/resource-policy/compliance", "")
		if status != http.StatusOK {
			t.Fatalf("compliance: %d %s", status, body)
		}
		return decode(t, body)
	}
	category := func(c map[string]any, kind string) string {
		b, _ := json.Marshal(c["categories"].(map[string]any)[kind])
		return string(b)
	}
	c := compliance()
	if c["total_devices"] != 3.0 || c["no_policy"] != 3.0 || c["with_policy"] != 0.0 || category(c, "usb") != `{"enforced":0,"total":3}` {
		t.Fatalf("without rules: %v", c)
	}
	asConsole(t, srv, http.MethodPost, "/api/devices/PEERAAA1/resources/usb", `{"storage_policy":"blocked"}`)
	// Allows everything: limits nothing
	asConsole(t, srv, http.MethodPost, "/api/devices/PEERBBB2/resources/optical", `{"policy":"allowed"}`)
	c = compliance()
	if c["with_policy"] != 1.0 || c["no_policy"] != 2.0 || category(c, "usb") != `{"enforced":1,"total":3}` || category(c, "optical") != `{"enforced":0,"total":3}` {
		t.Fatalf("with one device's rule: %v", c)
	}
	asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{"optical":{"policy":"blocked"}}`)
	c = compliance()
	// PEERBBB2's own optical rule allows everything and wins over the default
	if c["with_policy"] != 2.0 || c["no_policy"] != 1.0 || category(c, "optical") != `{"enforced":2,"total":3}` {
		t.Fatalf("with a default: %v", c)
	}
}

// Removing a device's own rule of one kind hands that kind back to the
// default; its other kinds stay (#519).
func TestDeviceResourceRuleRemoved(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	for _, call := range [][2]string{
		{"/api/devices/PEERAAA1/resources/usb", `{"storage_policy":"allowed"}`},
		{"/api/devices/PEERAAA1/resources/optical", `{"policy":"blocked"}`},
	} {
		if status, body := asConsole(t, srv, http.MethodPost, call[0], call[1]); status != http.StatusOK {
			t.Fatalf("save %s: %d %s", call[0], status, body)
		}
	}
	if status, body := asConsole(t, srv, http.MethodPut, "/api/org/default/resource-policy", `{"usb":{"storage_policy":"blocked"}}`); status != http.StatusOK {
		t.Fatalf("save the default: %d %s", status, body)
	}

	status, body := asConsole(t, srv, http.MethodDelete, "/api/devices/PEERAAA1/resources/usb", "")
	if status != http.StatusOK {
		t.Fatalf("remove usb: %d %s", status, body)
	}
	if !strings.Contains(body, `"usb":{"storage_policy":"blocked","whitelist":[],"audit_log":true}`) ||
		!strings.Contains(body, `"sources":{"optical":"device","usb":"default"}`) {
		t.Errorf("after removing usb the device follows %s, want the default's usb and its own optical", body)
	}
	list, err := database.ResourcePolicies("device", "PEERAAA1")
	if err != nil || len(list) != 1 || list[0].Kind != "optical" {
		t.Errorf("the device keeps %d rules (%v), want its optical one", len(list), err)
	}

	// Again: nothing to remove, the same answer
	if status, body := asConsole(t, srv, http.MethodDelete, "/api/devices/PEERAAA1/resources/usb", ""); status != http.StatusOK || !strings.Contains(body, `"usb":"default"`) {
		t.Errorf("removing it again: %d %s", status, body)
	}
	for _, c := range []struct {
		path   string
		status int
		error  string
	}{
		{"/api/devices/PEERAAA1/resources/printers", 404, "Unknown kind of rule"},
		{"/api/devices/NOSUCH01/resources/usb", 404, "Device not found"},
	} {
		if status, body := asConsole(t, srv, http.MethodDelete, c.path, ""); status != c.status || decode(t, body)["error"] != c.error {
			t.Errorf("DELETE %s: %d %s, want %d %q", c.path, status, body, c.status, c.error)
		}
	}
}
