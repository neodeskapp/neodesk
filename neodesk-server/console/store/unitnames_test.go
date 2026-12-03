package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// A report saved before the formats standard names its seconds *_secs:
// the migration renames them, so the console reads only the names of now.
func TestMigrationNamesTheUnitsInSavedReports(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		old := `{"total_active_secs": 5, "total_idle_secs": 2, "top_applications": [{"name": "Mail", "total_secs": 3}]}`
		if _, err := db.Exec(ctx, "INSERT INTO saved_reports (title, report_type, payload) VALUES ('old', 'activity', ?)", old); err != nil {
			t.Fatal(err)
		}
		if err := db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		var payload string
		if err := db.QueryRow(ctx, "SELECT "+map[bool]string{true: "payload::text", false: "payload"}[db.IsPostgres()]+" FROM saved_reports WHERE title = 'old'").Scan(&payload); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{`"total_active_seconds"`, `"total_idle_seconds"`, `"total_seconds"`} {
			if !strings.Contains(payload, name) {
				t.Errorf("payload %s has no %s", payload, name)
			}
		}
		if strings.Contains(payload, "_secs") {
			t.Errorf("payload %s still has a name with _secs", payload)
		}
	})
}
