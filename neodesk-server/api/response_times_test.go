package api

import (
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// houseTime is the API's time form: milliseconds, UTC.
var houseTime = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`)

// The response view answers every time in the API's form, and one that
// isn't set as null.
func TestResponseViewTimesAreInTheHouseFormOrNull(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen, CapResponseIsolate)
	_, view := callResponse(t, d.srv, http.MethodGet, d.id, "super_admin", "", nil)
	state, _ := view["state"].(map[string]any)
	for _, k := range []string{"blocked_since", "isolated_since", "isolated_until", "report_at"} {
		if v, ok := state[k]; !ok || v != nil {
			t.Fatalf("unset %s is %#v, want null", k, state[k])
		}
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseLockScreen}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate, Until: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, view = callResponse(t, d.srv, http.MethodGet, d.id, "super_admin", "", nil)
	state, _ = view["state"].(map[string]any)
	for _, k := range []string{"isolated_since", "isolated_until"} {
		if v, _ := state[k].(string); !houseTime.MatchString(v) {
			t.Fatalf("%s %#v", k, state[k])
		}
	}
	actions, _ := view["actions"].([]any)
	if len(actions) != 2 {
		t.Fatalf("actions %v", actions)
	}
	for _, raw := range actions {
		a := raw.(map[string]any)
		if v, _ := a["requested_at"].(string); !houseTime.MatchString(v) {
			t.Fatalf("requested_at %#v", a["requested_at"])
		}
		if a["finished_at"] != nil || a["shown_at"] != nil {
			t.Fatalf("open action's times %v", a)
		}
		if a["action"] == "lock_screen" {
			if v, _ := a["expires_at"].(string); !houseTime.MatchString(v) {
				t.Fatalf("expires_at %#v", a["expires_at"])
			}
		}
	}
}
