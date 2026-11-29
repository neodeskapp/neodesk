package ndapi_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/brandmode"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// GET /api/nd/branding sends the client branding's support contact, the
// one POST /api/branding stores, in custom mode, and none in NeoDesk mode
// (BUGS BR6).
func TestBrandingSendsTheClientSupportContact(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		w := routetest.New(t, routetest.Options{DB: db})
		svc := w.Server.Deps().Branding
		svc.LoadBranding(ctx)
		contact := func() any {
			t.Helper()
			res := w.SignedOut().Do("GET", "/api/nd/branding", "")
			if res.Status != 200 {
				t.Fatalf("GET /api/nd/branding: %d %s", res.Status, res.Body)
			}
			var answer map[string]any
			if err := json.Unmarshal([]byte(res.Body), &answer); err != nil {
				t.Fatal(err)
			}
			return answer["support_contact"]
		}
		setMode := func(mode string) {
			t.Helper()
			if err := svc.SetMode(ctx, mode); err != nil {
				t.Fatal(err)
			}
		}

		setMode(brandmode.Custom)
		if got := contact(); got != "" {
			t.Errorf("custom mode, nothing stored: support_contact %#v, want \"\"", got)
		}

		if _, err := db.Exec(ctx, `INSERT INTO server_config (key, value) VALUES ('branding_support_contact', 'Nordlicht IT, +49 40 1234')
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`); err != nil {
			t.Fatal(err)
		}
		if got := contact(); got != "Nordlicht IT, +49 40 1234" {
			t.Errorf("custom mode with a stored contact: support_contact %#v, want the stored one", got)
		}

		setMode(brandmode.NeoDesk)
		if got := contact(); got != "" {
			t.Errorf("NeoDesk mode with a stored contact: support_contact %#v, want \"\"", got)
		}
	})
}
