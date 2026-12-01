package settings_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/auditlog"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

func chainedSite(t *testing.T, db *store.DB, overrides routetest.Overrides) *site {
	t.Helper()
	exec(t, db, `CREATE TABLE IF NOT EXISTS server_config (key TEXT PRIMARY KEY, value TEXT DEFAULT '')`)
	if err := auditlog.Ensure(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return newSite(t, db, overrides, nil)
}

func TestAuditRetentionIsASettingWithAnAuditEntry(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		s := chainedSite(t, db, routetest.Overrides{"global_admin": {"server.config": false, "audit.view": true}})
		admin := s.As("super_admin")
		res := admin.Do(http.MethodGet, "/api/settings/audit/retention", "")
		if res.Status != http.StatusOK || res.Body != `{"success":true,"data":{"days":90,"default_days":90,"max_days":3650}}` {
			t.Fatalf("default: %d %s", res.Status, res.Body)
		}
		for _, bad := range []string{`{}`, `{"days":-1}`, `{"days":3651}`, `{"days":1.5}`, `{"days":"many"}`} {
			if res := admin.Do(http.MethodPut, "/api/settings/audit/retention", bad); res.Status != http.StatusBadRequest || !strings.Contains(res.Body, "invalid_days") {
				t.Errorf("%s: %d %s", bad, res.Status, res.Body)
			}
		}
		if res := admin.Do(http.MethodPut, "/api/settings/audit/retention", `{"days":0}`); res.Status != http.StatusOK || !strings.Contains(res.Body, `"days":0`) {
			t.Fatalf("0: %d %s", res.Status, res.Body)
		}
		if got := auditlog.RetentionDays(context.Background(), db); got != 0 {
			t.Fatalf("saved %d", got)
		}
		if got := lastAudit(t, s.World); !strings.HasPrefix(got, "audit_retention_changed|Audit log and server events kept for 90 days, now until deleted|") {
			t.Fatalf("audit entry %q", got)
		}
		// reading needs audit.view, changing server.config
		reader := s.As("global_admin")
		if res := reader.Do(http.MethodGet, "/api/settings/audit/retention", ""); res.Status != http.StatusOK {
			t.Fatalf("read with audit.view: %d %s", res.Status, res.Body)
		}
		if res := reader.Do(http.MethodPut, "/api/settings/audit/retention", `{"days":30}`); res.Status != http.StatusForbidden {
			t.Fatalf("change without server.config: %d %s", res.Status, res.Body)
		}
	})
}

func TestAuditVerifyAnswersTheFirstEntryThatDoesNotFit(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		s := chainedSite(t, db, nil)
		admin := s.As("super_admin")
		ctx := context.Background()
		l := auditlog.New(db)
		for _, d := range []string{"one", "two", "three"} {
			if err := l.Write(ctx, 0, "test_action", d, ""); err != nil {
				t.Fatal(err)
			}
		}
		res := admin.Do(http.MethodPost, "/api/settings/audit/verify", "{}")
		if res.Status != http.StatusOK || !strings.Contains(res.Body, `"ok":true`) {
			t.Fatalf("whole chain: %d %s", res.Status, res.Body)
		}
		if got := lastAudit(t, s.World); !strings.HasPrefix(got, "audit_verified|Hash chain checked: ") || !strings.Contains(got, "whole up to chain number") {
			t.Fatalf("audit entry %q", got)
		}
		var id int64
		if err := db.QueryRow(ctx, `SELECT id FROM audit_log WHERE details = 'two'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		exec(t, db, `UPDATE audit_log SET details = 'nothing' WHERE details = 'two'`)
		res = admin.Do(http.MethodPost, "/api/settings/audit/verify", "{}")
		body := decode(t, res.Body)
		data, _ := body["data"].(map[string]any)
		problem, _ := data["problem"].(map[string]any)
		if res.Status != http.StatusConflict || body["code"] != "audit_chain_broken" || problem == nil ||
			problem["id"] != float64(id) || problem["reason"] != "changed" {
			t.Fatalf("changed entry: %d %s", res.Status, res.Body)
		}
		if res := s.As("guest_issuer").Do(http.MethodPost, "/api/settings/audit/verify", "{}"); res.Status != http.StatusForbidden {
			t.Fatalf("without audit.view: %d %s", res.Status, res.Body)
		}
	})
}

// TestEveryAuditReaderMayCheckTheChain: the check of the hash chain only
// reads the audit log, so every role that reads it (audit.view) may run
// it, also with read access to the security audit section alone, where
// the panel guard refused the POST as a write. The retention stays a
// change for server.config.
func TestEveryAuditReaderMayCheckTheChain(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		s := chainedSite(t, db, nil)
		for _, role := range []string{"viewer", "operator", "server_admin"} {
			if res := s.As(role).Do(http.MethodPost, "/api/settings/audit/verify", "{}"); res.Status != http.StatusOK || !strings.Contains(res.Body, `"ok":true`) {
				t.Errorf("check as %s: %d %s", role, res.Status, res.Body)
			}
		}
		if res := s.As("viewer").Do(http.MethodPut, "/api/settings/audit/retention", `{"days":30}`); res.Status != http.StatusForbidden {
			t.Errorf("retention as viewer: %d %s", res.Status, res.Body)
		}
		if res := s.As("guest_issuer").Do(http.MethodPost, "/api/settings/audit/verify", "{}"); res.Status != http.StatusForbidden {
			t.Errorf("check without audit.view: %d %s", res.Status, res.Body)
		}
	})
}
