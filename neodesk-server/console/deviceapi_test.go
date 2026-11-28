package console

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/api"
	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
)

// apiCall is a request as the server's API got it.
type apiCall struct {
	method, target, body, remote string
}

// TestDeviceCallsOnTheConsolePort: an app installed with API=https://<the
// console's host> sends its calls to the console's port. The calls only the
// server's API answers reach it there, without a CSRF token, with their
// body and with the client's address behind a trusted proxy: enrollment,
// its status, deploy, pairing, the branding, the sealed heartbeat and the
// sealed audit records. The console's own calls stay with the console: a
// plain heartbeat, an audit record that is not sealed, other methods.
func TestDeviceCallsOnTheConsolePort(t *testing.T) {
	seen := make(chan apiCall, 16)
	w := newWorld(t, setup{
		trustProxy: "1",
		listener: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			seen <- apiCall{r.Method, r.URL.RequestURI(), string(body), r.RemoteAddr}
			rw.WriteHeader(http.StatusTeapot)
		}),
	})
	reached := func() *apiCall {
		select {
		case got := <-seen:
			return &got
		default:
			return nil
		}
	}
	const sealed = `{"id":"900100001","uuid":"dXVpZA==","neodesk_envelope":{"v":1,"box":"x"}}`

	for _, c := range []struct {
		method, target, body string
		header               []string
	}{
		{http.MethodPost, "/api/devices/register", `{"device_id":"900100001","uuid":"u","token":"t"}`, nil},
		{http.MethodGet, "/api/devices/register/status?device_id=900100001", "", nil},
		{http.MethodPost, "/api/devices/deploy", `{"id":"900100001"}`, nil},
		{http.MethodPost, "/api/pairing/redeem", `{"code":"123456"}`, nil},
		{http.MethodGet, "/api/branding", "", nil},
		{http.MethodPost, "/api/heartbeat", sealed, nil},
		{http.MethodPost, "/api/audit/conn", `{"neodesk_envelope":{"v":1}}`, []string{"X-NeoDesk-Envelope", "1", "X-NeoDesk-Device", "900100001"}},
		{http.MethodPost, "/api/audit/alarm", `{"neodesk_envelope":{"v":1}}`, []string{"X-NeoDesk-Envelope", "1"}},
	} {
		header := append([]string{"Content-Type", "application/json", "X-Forwarded-For", "203.0.113.9"}, c.header...)
		got := w.agent().do(c.method, c.target, c.body, header...)
		call := reached()
		if call == nil {
			t.Errorf("%s %s did not reach the API: %d %s", c.method, c.target, got.status, got.body)
			continue
		}
		if got.status != http.StatusTeapot {
			t.Errorf("%s %s answered %d, want the API's 418", c.method, c.target, got.status)
		}
		if call.method != c.method || call.target != c.target || call.body != c.body {
			t.Errorf("%s %s reached the API as %s %s %q", c.method, c.target, call.method, call.target, call.body)
		}
		if call.remote != "203.0.113.9:0" {
			t.Errorf("%s %s reached the API from %q, want the client behind the proxy", c.method, c.target, call.remote)
		}
	}

	for _, c := range []struct {
		method, target, body string
		header               []string
	}{
		{http.MethodPost, "/api/heartbeat", `{"id":"900100001","uuid":"u","cpu":5}`, nil},
		{http.MethodPost, "/api/heartbeat", `{"id":"900100001","neodesk_envelope":null}`, nil},
		{http.MethodPost, "/api/heartbeat", `not json`, nil},
		{http.MethodPost, "/api/audit/conn", `{"host_id":"900100001","conn_type":0}`, nil},
		{http.MethodPost, "/api/sysinfo", `{"id":"900100001"}`, []string{"X-NeoDesk-Envelope", "1"}},
		{http.MethodGet, "/api/devices/register", "", nil},
		{http.MethodPost, "/api/devices%2Fregister", `{"device_id":"900100001"}`, nil},
		{http.MethodPost, "/api/branding", `{"company_name":"x"}`, nil},
		{http.MethodGet, "/api/devices", "", nil},
		{http.MethodGet, "/api/health", "", nil},
	} {
		header := append([]string{"Content-Type", "application/json"}, c.header...)
		got := w.agent().do(c.method, c.target, c.body, header...)
		if call := reached(); call != nil {
			t.Errorf("%s %s %s reached the API (%d), want the console to answer it", c.method, c.target, c.body, got.status)
		}
	}

	// The console still answers a plain heartbeat itself
	got := w.agent().do(http.MethodPost, "/api/heartbeat", `{"id":"900100001","uuid":"u"}`, "Content-Type", "application/json")
	if got.status != http.StatusOK || got.json(t)["modified_at"] == nil {
		t.Errorf("plain heartbeat: %d %s, want the console's answer", got.status, got.body)
	}
}

// TestEnrollmentOnTheConsolePort: a new computer enrolls through the
// console's port with the server's API on the same database, and reads the
// company's branding there.
func TestEnrollmentOnTheConsolePort(t *testing.T) {
	db := storetest.Migrated(t)
	gdb := storetest.GoServer(t, db)
	cfg := config.DefaultConfig()
	cfg.EnrollmentMode = config.EnrollmentModeOpen
	apiSrv := api.New(cfg, gdb, peer.NewMap(), nil, "test")
	w := newWorld(t, setup{db: db, api: apiSrv.InternalHandler(), listener: apiSrv.ListenerHandler()})

	got := w.agent().do(http.MethodPost, "/api/devices/register",
		`{"device_id":"900100077","uuid":"machine-900100077","hostname":"front-desk","platform":"windows","device_type":"neodesk"}`,
		"Content-Type", "application/json")
	if got.status != http.StatusOK || got.json(t)["status"] != "approved" {
		t.Fatalf("register on the console's port: %d %s", got.status, got.body)
	}
	if p, err := gdb.GetPeer("900100077"); err != nil || p == nil {
		t.Fatalf("the enrolled computer has no peer row: %v %v", p, err)
	}

	got = w.agent().do(http.MethodGet, "/api/branding", "")
	var branding map[string]any
	if err := json.Unmarshal([]byte(got.body), &branding); got.status != http.StatusOK || err != nil {
		t.Fatalf("branding on the console's port: %d %s", got.status, got.body)
	}
	if _, ok := branding["company_name"]; !ok {
		t.Errorf("branding without company_name: %s", got.body)
	}
}
