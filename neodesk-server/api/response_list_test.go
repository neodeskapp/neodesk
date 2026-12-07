package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// The devices list carries the block and the isolation, only for a
// device that has one, so the console can offer an "Isolated" filter.
func TestPeerListCarriesTheResponseState(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate, CapResponseBlockSessions)
	if err := d.srv.db.UpsertPeer(&db.Peer{ID: "QUIETPEER1", UUID: "dXVpZA"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseBlockSessions}); err != nil {
		t.Fatal(err)
	}
	status, body := callAs(t, d.srv, Identity{Username: "apikey:console-bridge", Role: auth.RoleAdmin}, http.MethodGet, "/api/peers", "")
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, body)
	}
	var peers []map[string]any
	if err := json.Unmarshal([]byte(body), &peers); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	seen := 0
	for _, p := range peers {
		switch p["id"] {
		case d.id:
			seen++
			if p["response_blocked"] != true || p["response_isolation"] != "pending" {
				t.Fatalf("isolated device %v", p)
			}
		case "QUIETPEER1":
			seen++
			if _, ok := p["response_isolation"]; ok {
				t.Fatalf("a device without a state carries one: %v", p)
			}
		}
	}
	if seen != 2 || !strings.Contains(body, "response_blocked") {
		t.Fatalf("list %s", body)
	}
}
