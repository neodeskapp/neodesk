package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// plainBeat sends a heartbeat without an envelope, as anyone who knows the
// device's id and uuid can, and answers the decoded answer.
func plainBeat(t *testing.T, d *responseDevice, extra map[string]any) map[string]any {
	t.Helper()
	body := map[string]any{"id": d.id, "uuid": d.uuid}
	for k, v := range extra {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/heartbeat", bytes.NewReader(raw))
	req.RemoteAddr = "198.51.100.11:1234"
	rec := httptest.NewRecorder()
	d.srv.handleClientHeartbeat(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("plain heartbeat %d %s", rec.Code, rec.Body.String())
	}
	return out
}

// A plain heartbeat can't steer or finish the end-sessions action of a
// device that signs its heartbeats: only verified heartbeats name its
// connections and get the disconnect.
func TestPlainHeartbeatCantFakeEndSessions(t *testing.T) {
	d := newResponseDevice(t)
	d.beat(t, map[string]any{"conns": []int{5, 7}})
	a, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseEndSessions})
	if err != nil {
		t.Fatal(err)
	}
	if out := plainBeat(t, d, map[string]any{"conns": []int{99}}); out["disconnect"] != nil {
		t.Fatalf("a plain heartbeat got disconnect %v", out["disconnect"])
	}
	plainBeat(t, d, nil)
	if got := action(t, d.srv, a.ActionID); got.Status != db.ResponsePending || got.LegacyConns != "" {
		t.Fatalf("plain heartbeats changed the action: %+v", got)
	}
	raw, _ := json.Marshal(d.beat(t, map[string]any{"conns": []int{5, 7}})["disconnect"])
	if string(raw) != "[5,7]" {
		t.Fatalf("verified heartbeat's disconnect %s", raw)
	}
	d.beat(t, nil)
	if got := action(t, d.srv, a.ActionID); got.Status != db.ResponseDone || got.Result != `{"ended":2,"verified":true}` {
		t.Fatalf("action %+v", got)
	}
}

// A client that never signed keeps the plain path, and its result says
// it is unverified.
func TestUnsignedClientEndSessionsIsMarkedUnverified(t *testing.T) {
	signed := newResponseDevice(t)
	// A device row without a key: a client that never signed
	d := &responseDevice{srv: signed.srv, id: "PLAINDEV1", uuid: "dXVpZC1wbGFpbg"}
	if err := d.srv.db.UpsertPeer(&db.Peer{ID: d.id, UUID: d.uuid}); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.srv.db.GetPeer(d.id); p == nil || len(p.PK) != 0 {
		t.Fatalf("peer %+v", p)
	}
	plainBeat(t, d, map[string]any{"conns": []int{3}})
	a, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseEndSessions})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(plainBeat(t, d, map[string]any{"conns": []int{3}})["disconnect"])
	if string(raw) != "[3]" {
		t.Fatalf("disconnect %s", raw)
	}
	plainBeat(t, d, nil)
	if got := action(t, d.srv, a.ActionID); got.Status != db.ResponseDone || got.Result != `{"ended":1,"verified":false}` {
		t.Fatalf("action %+v", got)
	}
}

// Neither commands nor the state go into the answer to a plain heartbeat,
// and a report in a plain heartbeat is not read.
func TestPlainHeartbeatGetsNoResponseAndSendsNoReport(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen, CapResponseIsolate)
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseLockScreen}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate}); err != nil {
		t.Fatal(err)
	}
	out := plainBeat(t, d, map[string]any{"response_report": map[string]any{"v": 1, "revision": 1, "outcome": "done",
		"isolated": false, "released_by": "local_admin"}})
	if out["telemetry_commands"] != nil || out["response_state"] != nil || out["neodesk_envelope"] != nil {
		t.Fatalf("plain answer %v", out)
	}
	st, err := d.srv.db.Response().GetResponseState(d.id)
	if err != nil || st == nil || !st.Isolated || st.Report != "" {
		t.Fatalf("a plain report changed the state: %+v (%v)", st, err)
	}
}

// A device that reports a higher revision than the server has (a restored
// server, a device deleted and added again) has its state taken as in
// force, above its revision, so the server's next change reaches it.
func TestHigherReportedRevisionIsTakenAsInForce(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate, CapResponseBlockSessions)
	d.beat(t, map[string]any{"response_report": map[string]any{"v": 1, "revision": 7, "outcome": "done",
		"isolated": true, "isolated_since": "2026-12-07T10:00:00.000Z", "confirmed": true, "blocked": true,
		"blocked_since": "2026-12-07T09:00:00.000Z"}})
	st, err := d.srv.db.Response().GetResponseState(d.id)
	if err != nil || st == nil || st.Revision != 8 || !st.Isolated || !st.Blocked || st.IsolatedBy != ResponseFoundOnDevice ||
		st.IsolatedSince != "2026-12-07T10:00:00Z" {
		t.Fatalf("state %+v (%v)", st, err)
	}
	wire := d.beat(t, nil)["response_state"].(map[string]any)
	if wire["revision"] != float64(8) || wire["isolation"] == nil || wire["block_sessions"] == nil {
		t.Fatalf("answer %v", wire)
	}
	release, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseRelease})
	if err != nil || release.Revision != 9 {
		t.Fatalf("release %+v (%v)", release, err)
	}
	// A lower report changes nothing
	d.beat(t, map[string]any{"response_report": map[string]any{"v": 1, "revision": 3, "outcome": "done"}})
	if st, _ := d.srv.db.Response().GetResponseState(d.id); st.Revision != 9 || !st.Blocked {
		t.Fatalf("a lower report moved the state: %+v", st)
	}
}

// A release the device reports ends an isolation on the server, never the
// server's block, and only for the server's current revision.
func TestDeviceReleaseNeverLiftsTheBlock(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate, CapResponseBlockSessions)
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseBlockSessions}); err != nil {
		t.Fatal(err)
	}
	// A release that names an older revision is not taken
	d.beat(t, map[string]any{"response_report": map[string]any{"v": 1, "revision": 1, "outcome": "done",
		"isolated": false, "released_by": "local_admin"}})
	if st, _ := d.srv.db.Response().GetResponseState(d.id); !st.Isolated || st.Revision != 2 {
		t.Fatalf("a release of an old revision was taken: %+v", st)
	}
	d.beat(t, map[string]any{"response_report": map[string]any{"v": 1, "revision": 2, "outcome": "done",
		"isolated": false, "blocked": false, "released_by": "local_admin"}})
	st, _ := d.srv.db.Response().GetResponseState(d.id)
	if st.Isolated || !st.Blocked || st.Revision != 3 {
		t.Fatalf("state after the device's release %+v", st)
	}
}

// Isolation is refused when the server can't name its public endpoints,
// and a sealed answer to a device that takes the state fails rather than
// go out without it.
func TestIsolationNeedsThePublicEndpoints(t *testing.T) {
	d := newResponseDevice(t, CapResponseIsolate)
	d.srv.SetResponseEndpoints(func() (ResponseEndpoints, bool) { return ResponseEndpoints{}, false })
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate}); !errors.Is(err, ErrResponseServerAddress) {
		t.Fatalf("isolate without endpoints: %v", err)
	}
	d.srv.SetResponseEndpoints(func() (ResponseEndpoints, bool) {
		return ResponseEndpoints{API: "https://desk.example.com", IDServer: "id.example.com"}, true
	})
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseIsolate}); err != nil {
		t.Fatal(err)
	}
	// The endpoints go away while the device is isolated
	d.srv.SetResponseEndpoints(nil)
	d.seq++
	payload := desktopIdentity(d.id, d.uuid, "")
	payload["capabilities"] = []string{CapResponseIsolate}
	resp := postHeartbeat(t, d.srv, d.id, d.uuid, sealClientHeartbeat(t, d.srv, d.id, d.priv, d.seq, payload, d.rpub))
	if resp["neodesk_envelope"] != nil || resp["error"] != "response_state_unavailable" {
		t.Fatalf("answer without a buildable state: %v", resp)
	}
}

// Message texts refuse format characters as well as control characters.
func TestMessageRefusesFormatCharacters(t *testing.T) {
	d := newResponseDevice(t, CapResponseMessage)
	for _, title := range []string{"Pay ‮TI ruoy", "zero​width", "bell\a"} {
		var inv *ResponseInvalidError
		if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseMessage, Title: title, Text: "x"}); !errors.As(err, &inv) {
			t.Fatalf("title %q: %v, want refused", title, err)
		}
	}
	if got := plainText("Grüße, ok", 80, false); !got {
		t.Fatal("plain letters refused")
	}
}

// At most 20 actions wait for one device.
func TestOpenActionsPerDeviceAreCapped(t *testing.T) {
	d := newResponseDevice(t, CapResponseLockScreen)
	for i := range responseOpenMax {
		if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseLockScreen}); err != nil {
			t.Fatalf("lock %d: %v", i, err)
		}
	}
	if _, err := d.srv.IssueResponse(ResponseRequest{DeviceID: d.id, Kind: db.ResponseLockScreen}); !errors.Is(err, ErrResponseTooMany) {
		t.Fatalf("lock past the cap: %v", err)
	}
}
