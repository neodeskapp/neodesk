package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// A device whose new sessions are blocked and that is isolated is
// released when it moves to another organization, with audit entries
// that name the move; moving it back without anything in force writes
// nothing.
func TestAMovedDeviceIsReleased(t *testing.T) {
	d := newResponseDevice(t, CapResponseBlockSessions, CapResponseIsolate)
	var mu sync.Mutex
	var audits []string
	d.srv.SetResponseAudit(func(e ResponseAuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		audits = append(audits, e.Action+"|"+e.Details)
	})
	for _, kind := range []string{db.ResponseBlockSessions, db.ResponseIsolate} {
		if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: kind, By: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	d.beat(t, map[string]any{"response_report": map[string]any{"v": 1, "revision": 2, "outcome": "done", "blocked": true, "isolated": true}})
	if st, _ := d.srv.db.Response().GetResponseState(d.id); st == nil || !st.Blocked || !st.Isolated {
		t.Fatalf("in force before the move: %+v", st)
	}
	for _, id := range []string{"org-from", "org-to"} {
		if err := d.srv.db.CreateOrganization(&db.Organization{ID: id, Name: id, Slug: id, Settings: "{}", CreatedAt: httpx.TimeOf(time.Now().UTC())}); err != nil {
			t.Fatal(err)
		}
	}
	assign := func(org string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/org/"+org+"/devices", strings.NewReader(`{"device_id":"`+d.id+`"}`))
		r.SetPathValue("id", org)
		w := httptest.NewRecorder()
		d.srv.handleAssignOrgDevice(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("assign to %s: %d %s", org, w.Code, w.Body)
		}
	}
	assign("org-from")
	// The first organization: it had none, so the move releases
	mu.Lock()
	n := len(audits)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("a device that joined an organization from none: %d entries %v", n, audits)
	}
	open, err := d.srv.db.Response().ListOpenResponseActions(d.id)
	if err != nil || len(open) != 2 {
		t.Fatalf("release actions after the move: %d (%v)", len(open), err)
	}
	kinds := map[string]bool{}
	for _, a := range open {
		kinds[a.Kind] = true
	}
	if !kinds[db.ResponseAllowSessions] || !kinds[db.ResponseRelease] {
		t.Errorf("the releases asked: %v", kinds)
	}
	mu.Lock()
	for _, a := range audits {
		if !strings.HasPrefix(a, "device_response_requested|") || !strings.Contains(a, "moved to another organization") ||
			!strings.Contains(a, "moved_from=none") || !strings.Contains(a, "moved_to=org-from") {
			t.Errorf("audit entry of the release: %s", a)
		}
	}
	audits = nil
	mu.Unlock()
	// Assigned to the same organization again: no move, nothing more
	assign("org-from")
	mu.Lock()
	defer mu.Unlock()
	if len(audits) != 0 {
		t.Errorf("a repeated assignment wrote %v", audits)
	}
}
