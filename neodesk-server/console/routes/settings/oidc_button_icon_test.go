package settings_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// The icon of the OIDC button is a setting of its own: a save that names
// only it goes on to the server, one that is no image stops at the
// console with its field, and the audit entry names neither.
func TestOIDCButtonIconSave(t *testing.T) {
	s := newSite(t, nil, nil, nil)
	admin := s.As("admin")
	s.API.On("PUT /api/auth/oidc/config", http.StatusOK, `{"status":"ok"}`)
	s.API.Calls()

	icon := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))
	body := `{"button_icon":"` + icon + `"}`
	if res := admin.Do("PUT", "/api/settings/oidc", body); res.Status != http.StatusOK || res.Body != `{"success":true}` {
		t.Fatalf("save the icon: %d %s", res.Status, res.Body)
	}
	if calls := saves(s.API.Calls()); len(calls) != 1 || calls[0] != "PUT /api/auth/oidc/config "+body {
		t.Errorf("sent %v", calls)
	}
	if row := lastAudit(t, s.World); row != "oidc_config_updated|Updated OIDC configuration|127.0.0.1|1" {
		t.Errorf("audit %.200s", row)
	}

	html := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<html><script>alert(1)</script></html>`))
	res := admin.Do("PUT", "/api/settings/oidc", `{"button_icon":"`+html+`"}`)
	if res.Status != http.StatusBadRequest || res.Body != `{"success":false,"error":"settings.signin.check_icon_type","field":"button_icon"}` {
		t.Errorf("HTML as icon: %d %s", res.Status, res.Body)
	}
	if calls := saves(s.API.Calls()); len(calls) != 0 {
		t.Errorf("a refused icon reached the server: %v", calls)
	}
	for _, row := range s.World.AuditRows() {
		if strings.Contains(row, "base64") {
			t.Errorf("an audit entry carries the image: %.200s", row)
		}
	}
}
