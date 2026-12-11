package maintenance

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The quiet hours' summaries are looked at every minute. Without a stale
// claim to free and nothing to send, the console's write connection is
// left alone, so a lock another connection holds on the SQLite file
// doesn't park it (#1123). A stale claim is still freed and its summary
// sent.
func TestQuietSummariesWithNothingToDoLeaveTheWriterAlone(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 7, 5, 0, 0, time.UTC)
	s := New(Options{DB: db, Logger: quiet{}})
	rule := addOfflineRule(t, db)
	// claimed by another instance a minute ago
	claim := fmt.Sprintf("%013d-other", now.Add(-time.Minute).UnixMilli())
	if _, err := db.Exec(ctx, `INSERT INTO maintenance_alert_marks (alert_id, kind, rule_id, device_id, created_ms, summary_claim)
		VALUES (1, 'quiet', ?, 'PC000001', ?, ?)`, rule, now.Add(-time.Hour).UnixMilli(), claim); err != nil {
		t.Fatal(err)
	}

	release := storetest.HoldFile(t, db)
	storetest.AtOnce(t, "the quiet summaries", func() error {
		s.sendSummaries(ctx, now)
		return nil
	})
	release()

	s.sendSummaries(ctx, now.Add(claimStale+time.Minute))
	var got string
	var summarized int64
	if err := db.QueryRow(ctx, `SELECT summary_claim, summarized_ms FROM maintenance_alert_marks WHERE alert_id = 1`).Scan(&got, &summarized); err != nil {
		t.Fatal(err)
	}
	if got == claim || summarized == 0 {
		t.Fatalf("after the claim went stale: claim %q, summarized at %d; want a new claim, summarized", got, summarized)
	}
}
