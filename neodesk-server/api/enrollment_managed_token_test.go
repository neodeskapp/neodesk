package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
)

// enrollmentTokenFixture creates a server in the given enrollment mode with one
// active enrollment token, returning the plain token string.
func enrollmentTokenFixture(t *testing.T, mode string) (*Server, string) {
	t.Helper()
	database := testSetupDB(t)
	t.Cleanup(func() { database.Close() })

	cfg := config.DefaultConfig()
	cfg.EnrollmentMode = mode
	srv := New(cfg, database, peer.NewMap(), nil, "test")

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	tokenValue := base64.RawURLEncoding.EncodeToString(raw)
	token := &db.DeviceToken{
		Token:     tokenValue,
		TokenHash: hashToken(tokenValue),
		Name:      "test enrollment token",
		Status:    db.TokenStatusActive,
		MaxUses:   1,
	}
	if err := database.CreateDeviceToken(token); err != nil {
		t.Fatalf("CreateDeviceToken: %v", err)
	}
	return srv, tokenValue
}

func registerWithToken(t *testing.T, srv *Server, deviceID, token string) *httptest.ResponseRecorder {
	t.Helper()
	payload := map[string]any{
		"device_id":   deviceID,
		"uuid":        "machine-" + deviceID,
		"hostname":    "token-host",
		"platform":    "linux",
		"device_type": "neodesk-desktop",
	}
	if token != "" {
		payload["token"] = token
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/devices/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleDeviceRegister(rec, req)
	return rec
}

// A token in managed mode must admit the device immediately.
//
// Managed mode is the default operator-facing mode, and the approval-queue
// answer it used to give for every request meant a token-bearing unattended
// install waited for a human click forever — the exact scenario the token exists
// to remove.
func TestManagedEnrollmentAdmitsWithToken(t *testing.T) {
	srv, token := enrollmentTokenFixture(t, config.EnrollmentModeManaged)

	rec := registerWithToken(t, srv, "BD-MANAGED-TOKEN", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var resp EnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "approved" {
		t.Fatalf("status = %q, want approved", resp.Status)
	}
	if resp.DeviceToken == "" {
		t.Fatal("expected a device credential in the approved response")
	}
	// The device must really exist, not merely be reported as approved.
	peerRow, err := srv.db.GetPeer("BD-MANAGED-TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if peerRow == nil {
		t.Fatal("approved device has no peer row")
	}
}

// No token in managed mode keeps the operator approval queue.
func TestManagedEnrollmentWithoutTokenStaysPending(t *testing.T) {
	srv, _ := enrollmentTokenFixture(t, config.EnrollmentModeManaged)

	rec := registerWithToken(t, srv, "BD-MANAGED-PENDING", "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	var resp EnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "pending" {
		t.Fatalf("status = %q, want pending", resp.Status)
	}
}

// A wrong token must be refused loudly, not queued as if it were fine.
func TestManagedEnrollmentRejectsInvalidToken(t *testing.T) {
	srv, _ := enrollmentTokenFixture(t, config.EnrollmentModeManaged)

	rec := registerWithToken(t, srv, "BD-MANAGED-BADTOKEN", "not-a-real-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	var resp EnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "rejected" {
		t.Fatalf("status = %q, want rejected", resp.Status)
	}
	if resp.Error != "enrollment_token_rejected" {
		t.Fatalf("error = %q, want enrollment_token_rejected", resp.Error)
	}
	if pending, _ := srv.db.GetConfig(pendingDevicePrefix + "BD-MANAGED-BADTOKEN"); pending != "" {
		t.Fatal("a device with an invalid token must not enter the pending queue")
	}
}

// A token already bound to one device must not admit a second machine.
func TestEnrollmentTokenCannotAdmitSecondDevice(t *testing.T) {
	srv, token := enrollmentTokenFixture(t, config.EnrollmentModeManaged)

	if rec := registerWithToken(t, srv, "BD-TOKEN-FIRST", token); rec.Code != http.StatusOK {
		t.Fatalf("first device status = %d: %s", rec.Code, rec.Body.String())
	}

	rec := registerWithToken(t, srv, "BD-TOKEN-SECOND", token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed token status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if second, _ := srv.db.GetPeer("BD-TOKEN-SECOND"); second != nil {
		t.Fatal("replayed token admitted a second device")
	}
}

// Locked mode must keep working after the shared helper was extracted.
func TestLockedEnrollmentAdmitsWithToken(t *testing.T) {
	srv, token := enrollmentTokenFixture(t, "locked")

	rec := registerWithToken(t, srv, "BD-LOCKED-TOKEN", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var resp EnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "approved" {
		t.Fatalf("status = %q, want approved", resp.Status)
	}
}

// Locked mode without a token stays a hard refusal.
func TestLockedEnrollmentWithoutTokenIsRefused(t *testing.T) {
	srv, _ := enrollmentTokenFixture(t, "locked")

	rec := registerWithToken(t, srv, "BD-LOCKED-NOTOKEN", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

// assertRequestClosedBy checks that the waiting request of device is gone
// and its approval history names actor.
func assertRequestClosedBy(t *testing.T, srv *Server, device, actor string) {
	t.Helper()
	if pending, _ := srv.db.GetConfig(pendingDevicePrefix + device); pending != "" {
		t.Errorf("%s still waits for approval after it was admitted: %s", device, pending)
	}
	raw, _ := srv.db.GetConfig(enrollmentDecisionPrefix + device)
	var decision enrollmentDecision
	if err := json.Unmarshal([]byte(raw), &decision); err != nil {
		t.Fatalf("approval history of %s: %q: %v", device, raw, err)
	}
	if decision.Status != "approved" || decision.Actor != actor || decision.IP != "198.51.100.7" {
		t.Errorf("approval history of %s: %+v, want approved by %s from the queued address", device, decision, actor)
	}
}

// queueLikeTheIDServer puts device into the approval queue as the ID server
// does when a new device checks in in Managed mode (recordPendingEnrollment)
// and then sends its key registration from the machine with this uuid
// (notePendingRegisterUUID); "" leaves the request without one.
func queueLikeTheIDServer(t *testing.T, srv *Server, device, machineUUID string) {
	t.Helper()
	entry := map[string]any{"device_id": device, "hostname": "", "platform": "", "version": "", "ip": "198.51.100.7", "created_at": "2026-11-28T09:00:00Z"}
	if machineUUID != "" {
		entry["register_uuid"] = rendezvousUUIDHex([]byte(machineUUID))
	}
	data, _ := json.Marshal(entry)
	if err := srv.db.SetConfig(pendingDevicePrefix+device, string(data)); err != nil {
		t.Fatal(err)
	}
}

// assertRequestLeftForAnAdmin checks that the waiting request of device is
// still there and nothing says it was approved.
func assertRequestLeftForAnAdmin(t *testing.T, srv *Server, device string) {
	t.Helper()
	if pending, _ := srv.db.GetConfig(pendingDevicePrefix + device); pending == "" {
		t.Errorf("the waiting request of %s was closed", device)
	}
	if decision, _ := srv.db.GetConfig(enrollmentDecisionPrefix + device); decision != "" {
		t.Errorf("approval history of %s: %s, want none", device, decision)
	}
}

// A device the ID server queued when it checked in, before its registration
// with an enrollment token arrived, leaves the queue once the token admits
// it: the ID server refuses sessions to a device whose request is still
// open, so it would be in the organization and still unreachable, and
// still listed under Join requests.
func TestManagedTokenAdmissionClosesTheQueuedRequest(t *testing.T) {
	srv, token := enrollmentTokenFixture(t, config.EnrollmentModeManaged)
	queueLikeTheIDServer(t, srv, "BD-QUEUED-TOKEN", "machine-BD-QUEUED-TOKEN")

	rec := registerWithToken(t, srv, "BD-QUEUED-TOKEN", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	assertRequestClosedBy(t, srv, "BD-QUEUED-TOKEN", "token:test enrollment token")
}

// A token closes only the waiting request of the computer that registered
// with it. Someone holding the token who names another computer's queued
// id leaves that computer's request, its name and address, to an admin,
// and so does a request the ID server holds no uuid for.
func TestTokenAdmissionLeavesAnotherComputersRequest(t *testing.T) {
	srv, token := enrollmentTokenFixture(t, config.EnrollmentModeManaged)
	queueLikeTheIDServer(t, srv, "BD-OTHER-MACHINE", "the-real-machine")
	if rec := registerWithToken(t, srv, "BD-OTHER-MACHINE", token); rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	assertRequestLeftForAnAdmin(t, srv, "BD-OTHER-MACHINE")

	srv, token = enrollmentTokenFixture(t, config.EnrollmentModeManaged)
	queueLikeTheIDServer(t, srv, "BD-NO-UUID", "")
	if rec := registerWithToken(t, srv, "BD-NO-UUID", token); rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	assertRequestLeftForAnAdmin(t, srv, "BD-NO-UUID")
}

// The request the API itself queued names the computer's uuid and key; a
// registration closes it only with both.
func TestAdmittedRequestMatches(t *testing.T) {
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	queued := func(uuid, register, publicKey string) pendingDeployEntry {
		e := pendingDeployEntry{RegisterUUID: register}
		e.UUID, e.PublicKey = uuid, publicKey
		return e
	}
	for _, c := range []struct {
		name   string
		queued pendingDeployEntry
		req    EnrollmentRequest
		want   bool
	}{
		{"key registration of this machine", queued("", rendezvousUUIDHex([]byte("m-1")), ""), EnrollmentRequest{UUID: "m-1"}, true},
		{"own request with its key", queued("m-1", "", key(1)), EnrollmentRequest{UUID: "m-1", PublicKey: key(1)}, true},
		{"both uuids", queued("m-1", rendezvousUUIDHex([]byte("m-1")), ""), EnrollmentRequest{UUID: "m-1"}, true},
		{"key registration of another machine", queued("", rendezvousUUIDHex([]byte("m-2")), ""), EnrollmentRequest{UUID: "m-1"}, false},
		{"own request of another machine", queued("m-2", "", ""), EnrollmentRequest{UUID: "m-1"}, false},
		{"one of two uuids differs", queued("m-1", rendezvousUUIDHex([]byte("m-2")), ""), EnrollmentRequest{UUID: "m-1"}, false},
		{"another key", queued("m-1", "", key(1)), EnrollmentRequest{UUID: "m-1", PublicKey: key(2)}, false},
		{"no key sent", queued("m-1", "", key(1)), EnrollmentRequest{UUID: "m-1"}, false},
		{"request without a uuid", queued("", "", ""), EnrollmentRequest{UUID: "m-1"}, false},
		{"registration without a uuid", queued("", rendezvousUUIDHex([]byte("m-1")), ""), EnrollmentRequest{}, false},
	} {
		if got := admittedRequestMatches(c.queued, &c.req); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
