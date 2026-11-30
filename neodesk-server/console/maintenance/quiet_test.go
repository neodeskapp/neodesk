package maintenance

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// In a rule's quiet hours its alerts are written and nothing is sent;
// when the quiet hours end the recipients get one summary of all of them,
// not one mail per alert, also when two instances sweep at once.
func TestQuietHoursSendOneSummaryAtTheirEnd(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		rule := addOfflineRule(t, db)
		now := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC) // a Tuesday night
		c := &clock{t: now}
		f := &fleet{}
		f.set(offlineSince("PC000001", now.Add(-time.Hour)), offlineSince("PC000002", now.Add(-time.Hour)))
		r := newRig(t, db, c, f)
		var mu sync.Mutex
		var summaries []*Summary
		r.svc.o.Summary = func(_ context.Context, s *Summary) {
			mu.Lock()
			summaries = append(summaries, s)
			mu.Unlock()
		}
		if err := SetQuietHours(context.Background(), db, &QuietHours{RuleID: rule, Days: []string{"tue"}, StartTime: "22:00", EndTime: "07:00", Summary: SummarySend}); err != nil {
			t.Fatal(err)
		}
		r.sweep(t)
		if n := r.mail.n.Load(); n != 0 {
			t.Fatalf("%d mails in the quiet hours", n)
		}
		if got := alertRows(t, db); len(got) != 2 {
			t.Fatalf("alerts %+v, want both written", got)
		}
		r.svc.Sweep(context.Background())
		if len(summaries) != 0 {
			t.Fatalf("a summary while the quiet hours last: %+v", summaries)
		}

		c.set(time.Date(2026, 12, 2, 7, 5, 0, 0, time.UTC))
		other := newRig(t, db, c, f)
		other.svc.o.Summary = r.svc.o.Summary
		var wg sync.WaitGroup
		for _, s := range []*Service{r.svc, other.svc} {
			wg.Add(1)
			go func(s *Service) { defer wg.Done(); s.Sweep(context.Background()) }(s)
		}
		wg.Wait()
		r.svc.Sweep(context.Background())
		if len(summaries) != 1 || len(summaries[0].Items) != 2 || summaries[0].NotifyEmails != "ops@example.com" {
			t.Fatalf("summaries %+v, want one with both alerts", summaries)
		}
		if n := r.mail.n.Load() + other.mail.n.Load(); n != 0 {
			t.Fatalf("%d alert mails besides the summary", n)
		}
	})
}

// A severity at or above the rule's bypass is sent at once in the quiet
// hours; a rule that drops its summary sends nothing at their end.
func TestQuietHoursBypassAndDrop(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		rule := addOfflineRule(t, db)
		if _, err := db.Exec(context.Background(), `UPDATE alert_rules SET severity = 'critical' WHERE id = ?`, rule); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
		c := &clock{t: now}
		f := &fleet{}
		f.set(offlineSince("PC000001", now.Add(-time.Hour)))
		r := newRig(t, db, c, f)
		if err := SetQuietHours(context.Background(), db, &QuietHours{RuleID: rule, Days: []string{"tue"}, StartTime: "22:00", EndTime: "07:00",
			Summary: SummaryDrop, BypassSeverity: "critical"}); err != nil {
			t.Fatal(err)
		}
		r.sweep(t)
		if n := r.mail.n.Load(); n != 1 {
			t.Fatalf("%d mails, want the critical alert sent at once", n)
		}

		if _, err := db.Exec(context.Background(), `UPDATE alert_rules SET severity = 'warning' WHERE id = ?`, rule); err != nil {
			t.Fatal(err)
		}
		f.set(offlineSince("PC000002", now.Add(-time.Hour)))
		r.sweep(t)
		called := 0
		r.svc.o.Summary = func(context.Context, *Summary) { called++ }
		c.set(time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC))
		r.svc.Sweep(context.Background())
		if called != 0 || r.mail.n.Load() != 1 {
			t.Fatalf("a dropped summary went out: %d summaries, %d mails", called, r.mail.n.Load())
		}
		var left int
		_ = db.QueryRow(context.Background(), `SELECT COUNT(*) FROM maintenance_alert_marks WHERE kind = 'quiet' AND summarized_ms = 0`).Scan(&left)
		if left != 0 {
			t.Fatalf("%d quiet alerts left unsummarized", left)
		}
	})
}
