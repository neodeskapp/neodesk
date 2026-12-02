package settings_test

import (
	"net/http"
	"slices"
	"testing"
)

// Settings, Joining, "Server key": the check as the server has it, with
// the count of devices that connected without the key; turning it on
// passes {enforced:true} to the server and is noted in the audit log.
// It needs server.config.
func TestServerKeyCheckSetting(t *testing.T) {
	s := newSite(t, nil, nil, nil)
	admin := s.As("admin")
	s.API.On("GET /api/server-key-check", http.StatusOK, `{"enforced":false,"devices_without_key":3,"counting_since":"2026-11-22T10:00:00Z"}`)
	if res := admin.Do("GET", "/api/settings/server-key-check", ""); res.Body != `{"success":true,"data":{"enforced":false,"devices_without_key":3,"counting_since":"2026-11-22T10:00:00.000Z"}}` {
		t.Errorf("get: %d %s", res.Status, res.Body)
	}
	s.API.Calls()
	for _, body := range []string{`{}`, `{"enforced":"true"}`, `{"enforced":1}`} {
		if res := admin.Do("PUT", "/api/settings/server-key-check", body); res.Status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, res.Status, res.Body)
		}
	}
	if calls := s.API.Calls(); slices.ContainsFunc(calls, func(c string) bool { return c != "" && c[:3] == "PUT" }) {
		t.Errorf("refused saves wrote: %q", calls)
	}
	s.API.On("PUT /api/server-key-check", http.StatusOK, `{"enforced":true,"devices_without_key":3,"counting_since":"2026-11-22T10:00:00Z"}`)
	if res := admin.Do("PUT", "/api/settings/server-key-check", `{"enforced":true}`); res.Body != `{"success":true,"data":{"enforced":true,"devices_without_key":3,"counting_since":"2026-11-22T10:00:00.000Z"}}` {
		t.Errorf("save: %d %s", res.Status, res.Body)
	}
	if calls := s.API.Calls(); !slices.Contains(calls, `PUT /api/server-key-check {"enforced":true}`) {
		t.Errorf("calls: %q", calls)
	}
	if row := lastAudit(t, s.World); row != "server_key_check_changed|Server key check turned on: devices need the server's key to connect|127.0.0.1|1" {
		t.Errorf("audit %s", row)
	}
	if res := s.As("viewer").Do("PUT", "/api/settings/server-key-check", `{"enforced":false}`); res.Status != http.StatusForbidden {
		t.Errorf("viewer: %d", res.Status)
	}
	if res := s.As("viewer").Do("GET", "/api/settings/server-key-check", ""); res.Status != http.StatusForbidden {
		t.Errorf("viewer reads: %d", res.Status)
	}
}
