package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/timesync"
)

// previewCall answers GET path on the internal handler as the console.
func previewCall(t *testing.T, srv *Server, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req = req.WithContext(WithIdentity(req.Context(), consoleBridge))
	rec := httptest.NewRecorder()
	srv.InternalHandler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func previewPackage(t *testing.T, database db.Database) {
	t.Helper()
	if err := database.CreateBillingPackage(&db.BillingPackage{ID: "pkg-preview", Name: "Support", IncludedMinutes: 600, Currency: "EUR"}); err != nil {
		t.Fatal(err)
	}
}

// TestBillingPackagePreviewUsesTheServerClock: the month a preview shows
// by default, and the first of the months it offers, is the server
// clock's month in the billing zone, not the host's wall clock.
func TestBillingPackagePreviewUsesTheServerClock(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetTimeSyncService(timesync.NewService(database, timesync.Config{BillingTimezone: "Europe/Berlin"}))
	srv.now = func() time.Time { return time.Date(2025, 3, 31, 22, 30, 0, 0, time.UTC) }
	previewPackage(t, database)
	code, out := previewCall(t, srv, "/api/billing/packages/pkg-preview/preview")
	if code != http.StatusOK {
		t.Fatalf("preview: %d %v", code, out)
	}
	if out["period_ym"] != "2025-04" {
		t.Errorf("period_ym = %v, want 2025-04 (22:30 UTC on 31 March is April in Berlin)", out["period_ym"])
	}
	if periods, _ := out["available_periods"].([]any); len(periods) == 0 || periods[0] != "2025-04" {
		t.Errorf("available_periods = %v, want 2025-04 first", out["available_periods"])
	}
}

// TestBillingPackagePreviewRefusesAnInvalidZone: a billing zone that does
// not load is an error, not a preview computed in UTC under the zone's
// name.
func TestBillingPackagePreviewRefusesAnInvalidZone(t *testing.T) {
	srv, database := newInternalServer(t, nil)
	srv.SetTimeSyncService(timesync.NewService(database, timesync.Config{BillingTimezone: "Mars/Olympus_Mons"}))
	previewPackage(t, database)
	code, out := previewCall(t, srv, "/api/billing/packages/pkg-preview/preview?period=2025-03")
	if code != http.StatusBadRequest {
		t.Fatalf("preview with an invalid zone: %d %v, want 400", code, out)
	}
	if out["timezone"] != nil {
		t.Errorf("the answer names the zone %v as if it applied", out["timezone"])
	}
}
