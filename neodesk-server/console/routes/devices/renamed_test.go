package devices_test

import (
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// TestAvailabilityRefusesTheOldOffsetName: a day's availability asked with
// tz_offset is refused with a message that names tz_offset_minutes,
// instead of being read in the server's zone.
func TestAvailabilityRefusesTheOldOffsetName(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		w, _ := world(t, db, nil, nil)
		admin := w.As("admin")
		for _, query := range []string{"?day=2026-01-01&tz_offset=-60", "?tz_offset[]=60"} {
			got := admin.Do("GET", "/api/devices/A/availability"+query, "")
			if got.Status != 400 || !strings.Contains(got.Body, "tz_offset_minutes") {
				t.Errorf("%s: %d %s, want 400 naming tz_offset_minutes", query, got.Status, got.Body)
			}
		}
	})
}
