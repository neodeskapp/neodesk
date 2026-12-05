package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// sendStockShapedHeartbeat sends an unsealed heartbeat with the given members.
func sendStockShapedHeartbeat(t *testing.T, srv *Server, members map[string]any) {
	t.Helper()
	body, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/heartbeat", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.11:1234"
	rec := httptest.NewRecorder()
	srv.handleClientHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", rec.Code, rec.Body.String())
	}
}

// A device typed "neodesk" from a NeoDesk app that ran under its ID before
// and now sends the plain heartbeat of a stock RustDesk is typed RustDesk:
// its device password state says "stock", not "needs_update" (#671). A
// NeoDesk heartbeat, or one with another uuid, changes nothing.
func TestStockHeartbeatTypesTheDeviceAsRustDesk(t *testing.T) {
	srv, deviceID, deviceUUID, _, _, _ := newConnectionModeFixture(t)
	setType := func(kind string) {
		t.Helper()
		if err := srv.db.UpdatePeerFields(deviceID, map[string]string{"device_type": kind}); err != nil {
			t.Fatal(err)
		}
	}
	typeOf := func() string {
		t.Helper()
		p, err := srv.db.GetPeer(deviceID)
		if err != nil || p == nil {
			t.Fatalf("peer: %v", err)
		}
		return p.DeviceType
	}
	setType("neodesk")
	if got := srv.devicePasswordClient(deviceID); got != devicePasswordClientUpdate {
		t.Fatalf("before: %s", got)
	}

	// A NeoDesk app's plain heartbeat names its product
	sendStockShapedHeartbeat(t, srv, map[string]any{"id": deviceID, "uuid": deviceUUID, "ver": 1005000, "product_sku": "neodesk-desktop", "modified_at": 0})
	if got := typeOf(); got != "neodesk" {
		t.Fatalf("after a NeoDesk heartbeat: %q", got)
	}
	// Someone who doesn't know the uuid
	sendStockShapedHeartbeat(t, srv, map[string]any{"id": deviceID, "uuid": "b3RoZXI", "ver": 1005003, "modified_at": 0})
	if got := typeOf(); got != "neodesk" {
		t.Fatalf("after a heartbeat with another uuid: %q", got)
	}
	// A NeoDesk app on a plain-http API address between two telemetry
	// rounds: only id and uuid, without the envelope it can't send there
	// (#842)
	sendStockShapedHeartbeat(t, srv, map[string]any{"id": deviceID, "uuid": deviceUUID})
	if got := typeOf(); got != "neodesk" {
		t.Fatalf("after a NeoDesk heartbeat over http: %q", got)
	}
	// Stock RustDesk 1.5.3
	sendStockShapedHeartbeat(t, srv, map[string]any{"id": deviceID, "uuid": deviceUUID, "ver": 1005003, "modified_at": 0})
	if got := typeOf(); got != "rustdesk" {
		t.Fatalf("after a stock heartbeat: %q", got)
	}
	if got := srv.devicePasswordClient(deviceID); got != devicePasswordClientStock {
		t.Errorf("client after a stock heartbeat: %s", got)
	}

	// Other types (a Companion's support agent, the quick support app)
	// are not touched
	setType("os_agent")
	sendStockShapedHeartbeat(t, srv, map[string]any{"id": deviceID, "uuid": deviceUUID, "ver": 1005003, "modified_at": 0})
	if got := typeOf(); got != "os_agent" {
		t.Errorf("os_agent after a stock heartbeat: %q", got)
	}
}
