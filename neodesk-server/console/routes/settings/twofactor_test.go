package settings_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// Settings, Sign-in, "Require two-factor sign-in": the switch lives in the
// server's configuration; anything but "true" there is off, a save writes
// true or false and notes it in the audit log, and a body without the
// value is refused (A153).
func TestTwoFactorPolicy(t *testing.T) {
	s := newSite(t, nil, nil, nil)
	admin := s.As("admin")
	s.API.On("GET /api/config/require_two_factor", http.StatusOK, `{"value":""}`)
	s.API.On("GET /api/config/two_factor_policy", http.StatusOK, `{"value":""}`)
	const noRule = `"roles":[],"organizations":[],"trusted_providers":[],"organization_choices":[]`
	if res := admin.Do("GET", "/api/settings/two-factor", ""); res.Body != `{"success":true,"data":{"required":false,`+noRule+`}}` {
		t.Errorf("never saved: %s", res.Body)
	}
	s.API.On("GET /api/config/require_two_factor", http.StatusOK, `{"value":"true"}`)
	if res := admin.Do("GET", "/api/settings/two-factor", ""); res.Body != `{"success":true,"data":{"required":true,`+noRule+`}}` {
		t.Errorf("on: %s", res.Body)
	}
	s.API.Calls()

	s.API.On("PUT /api/config/require_two_factor", http.StatusOK, `{"status":"ok"}`)
	if res := admin.Do("PUT", "/api/settings/two-factor", `{"required":false}`); res.Body != `{"success":true}` {
		t.Errorf("save: %s", res.Body)
	}
	calls := s.API.Calls()
	if len(calls) != 3 || calls[2] != `PUT /api/config/require_two_factor {"value":"false"}` {
		t.Errorf("calls: %q", calls)
	}
	if row := lastAudit(t, s.World); row != "two_factor_policy_changed|Two-factor sign-in required: false|127.0.0.1|1" {
		t.Errorf("audit %s", row)
	}
	if res := admin.Do("PUT", "/api/settings/two-factor", `{}`); res.Status != http.StatusBadRequest {
		t.Errorf("empty body: %d %s", res.Status, res.Body)
	}
}

// The rule by role and organization: a save writes the server's key
// two_factor_policy with known roles, organizations and identity
// providers only, keeps what the body leaves out, and notes each change
// in the audit log; a role, provider or organization that does not exist
// and a value of the wrong type are refused and change nothing. The read
// lists the organizations the rule can name and leaves out one that was
// deleted.
func TestTwoFactorPolicyByRoleAndOrganization(t *testing.T) {
	s := newSite(t, nil, nil, nil)
	admin := s.As("admin")
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL)`,
		`INSERT INTO organizations (id, name, slug) VALUES ('org-b', 'Bravo', 'bravo'), ('org-a', 'alpha', 'alpha')`,
	} {
		if _, err := s.DB.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	s.API.On("GET /api/config/require_two_factor", http.StatusOK, `{"value":"false"}`)
	s.API.On("GET /api/config/two_factor_policy", http.StatusOK, `{"value":""}`)
	s.API.On("PUT /api/config/two_factor_policy", http.StatusOK, `{"status":"ok"}`)
	s.API.Calls()

	res := admin.Do("PUT", "/api/settings/two-factor", `{"roles":["operator","guest_issuer","operator"],"organizations":["org-a"],"trusted_providers":["saml"]}`)
	if res.Body != `{"success":true}` {
		t.Fatalf("save: %d %s", res.Status, res.Body)
	}
	calls := s.API.Calls()
	if want := `PUT /api/config/two_factor_policy {"value":"{\"roles\":[\"operator\",\"guest_issuer\"],\"organizations\":[\"org-a\"],\"trusted_providers\":[\"saml\"]}"}`; len(calls) == 0 || calls[len(calls)-1] != want {
		t.Errorf("calls: %q", calls)
	}
	if row := lastAudit(t, s.World); row != "two_factor_policy_changed|Two-factor sign-in required by role: operator, guest_issuer; by organization: alpha (org-a); identity providers trusted to ask for a second factor: saml|127.0.0.1|1" {
		t.Errorf("audit %s", row)
	}

	// Only the trusted providers: the rest stays
	s.API.On("GET /api/config/two_factor_policy", http.StatusOK, `{"value":"{\"roles\":[\"operator\"],\"organizations\":[\"org-a\",\"org-gone\"],\"trusted_providers\":[\"saml\"]}"}`)
	s.API.Calls()
	if res := admin.Do("PUT", "/api/settings/two-factor", `{"trusted_providers":[]}`); res.Body != `{"success":true}` {
		t.Fatalf("save providers: %s", res.Body)
	}
	calls = s.API.Calls()
	if want := `PUT /api/config/two_factor_policy {"value":"{\"roles\":[\"operator\"],\"organizations\":[\"org-a\",\"org-gone\"],\"trusted_providers\":[]}"}`; calls[len(calls)-1] != want {
		t.Errorf("partial save: %q", calls)
	}
	if row := lastAudit(t, s.World); row != "two_factor_policy_changed|identity providers trusted to ask for a second factor: none|127.0.0.1|1" {
		t.Errorf("audit %s", row)
	}

	// The read: the deleted organization is left out, the choices by name
	if res := admin.Do("GET", "/api/settings/two-factor", ""); res.Body != `{"success":true,"data":{"required":false,"roles":["operator"],"organizations":["org-a"],"trusted_providers":["saml"],"organization_choices":[{"id":"org-a","name":"alpha"},{"id":"org-b","name":"Bravo"}]}}` {
		t.Errorf("read: %s", res.Body)
	}

	audits := len(s.AuditRows())
	s.API.Calls()
	for _, body := range []string{
		`{"roles":["pro"]}`,
		`{"roles":["nobody"]}`,
		`{"roles":"operator"}`,
		`{"organizations":["org-x"]}`,
		`{"trusted_providers":["local"]}`,
		`{"required":"true"}`,
		`{"roles":["operator"],"trusted_providers":["github"]}`,
	} {
		if res := admin.Do("PUT", "/api/settings/two-factor", body); res.Status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, res.Status, res.Body)
		}
	}
	for _, call := range s.API.Calls() {
		if strings.HasPrefix(call, "PUT ") {
			t.Errorf("a refused body was saved: %s", call)
		}
	}
	if n := len(s.AuditRows()); n != audits {
		t.Errorf("refused bodies wrote %d audit rows", n-audits)
	}
	if res := s.As("operator").Do("PUT", "/api/settings/two-factor", `{"roles":[]}`); res.Status != http.StatusForbidden {
		t.Errorf("operator: %d", res.Status)
	}
}

// Settings, Sign-in, Security notices: a switch never saved is on, a save
// writes true or false for the switches it names and notes it in the audit
// log; an empty body and a value that is not true or false are refused.
func TestSecurityNoticeSwitches(t *testing.T) {
	s := newSite(t, nil, nil, nil)
	admin := s.As("admin")
	for _, key := range []string{"new_signin", "password_changed", "two_factor_changed", "email_changed"} {
		s.API.On("GET /api/config/security_notice_"+key, http.StatusOK, `{"value":""}`)
	}
	s.API.On("GET /api/config/security_notice_password_changed", http.StatusOK, `{"value":"false"}`)
	if res := admin.Do("GET", "/api/settings/security-notices", ""); res.Body != `{"success":true,"data":{"new_signin":true,"password_changed":false,"two_factor_changed":true,"email_changed":true}}` {
		t.Errorf("read: %s", res.Body)
	}
	s.API.Calls()
	s.API.On("PUT /api/config/security_notice_new_signin", http.StatusOK, `{"status":"ok"}`)
	if res := admin.Do("PUT", "/api/settings/security-notices", `{"new_signin":false}`); res.Body != `{"success":true}` {
		t.Errorf("save: %s", res.Body)
	}
	if calls := s.API.Calls(); len(calls) != 2 || calls[1] != `PUT /api/config/security_notice_new_signin {"value":"false"}` {
		t.Errorf("calls: %q", calls)
	}
	if row := lastAudit(t, s.World); row != "security_notices_changed|Security notices: new_signin=false|127.0.0.1|1" {
		t.Errorf("audit %s", row)
	}
	if res := admin.Do("PUT", "/api/settings/security-notices", `{}`); res.Status != http.StatusBadRequest {
		t.Errorf("empty body: %d %s", res.Status, res.Body)
	}
	if res := admin.Do("PUT", "/api/settings/security-notices", `{"new_signin":"no"}`); res.Status != http.StatusBadRequest {
		t.Errorf("text value: %d %s", res.Status, res.Body)
	}
	if res := s.As("operator").Do("GET", "/api/settings/security-notices", ""); res.Status != http.StatusForbidden {
		t.Errorf("operator: %d", res.Status)
	}
}
