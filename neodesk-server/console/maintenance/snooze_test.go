package maintenance

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// A paused rule raises nothing until its time; then it alerts again and
// the sweep writes that it turned itself back on, once, also when the
// console was restarted in between (a new service on the same database).
func TestAPausedRuleResumesAtItsTimeAfterARestart(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		rule := addOfflineRule(t, db)
		now := time.Now().Truncate(time.Second)
		c := &clock{t: now}
		f := &fleet{}
		f.set(offlineSince("PC000001", now.Add(-time.Hour)))
		r := newRig(t, db, c, f)
		if err := SetSnooze(context.Background(), db, &Snooze{RuleID: rule, UntilMS: httpx.MilliTime(now.Add(time.Hour).UnixMilli()), CreatedBy: "ops", CreatedMS: httpx.MilliTime(now.UnixMilli())}); err != nil {
			t.Fatal(err)
		}
		r.sweep(t)
		if got := alertRows(t, db); len(got) != 0 {
			t.Fatalf("a paused rule wrote %+v", got)
		}

		// The console restarts; when it comes back the pause is over
		c.set(now.Add(2 * time.Hour))
		var mu sync.Mutex
		var entries []string
		audit := func(_ context.Context, action, details string) {
			mu.Lock()
			entries = append(entries, action+" "+details)
			mu.Unlock()
		}
		restarted := newRig(t, db, c, f)
		restarted.svc.o.Audit = audit
		restarted.sweep(t)
		if got := alertRows(t, db); len(got) != 1 || got[0].device != "PC000001" {
			t.Fatalf("after the pause: %+v, want one alert", got)
		}
		restarted.svc.Sweep(context.Background())
		restarted.svc.Sweep(context.Background())
		if len(entries) != 1 || !strings.HasPrefix(entries[0], "alert_rule_resumed_automatically Rule #") || !strings.Contains(entries[0], "paused by ops") {
			t.Fatalf("audit %v, want one automatic resume", entries)
		}
		var left int
		_ = db.QueryRow(context.Background(), `SELECT COUNT(*) FROM maintenance_snoozes`).Scan(&left)
		if left != 0 {
			t.Fatalf("%d pauses left", left)
		}
	})
}

// A rule muted for one device raises nothing for it and alerts for the
// others.
func TestARuleMutedForOneDevice(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		rule := addOfflineRule(t, db)
		now := time.Now().Truncate(time.Second)
		c := &clock{t: now}
		f := &fleet{}
		f.set(offlineSince("NOISY001", now.Add(-time.Hour)), offlineSince("OTHER001", now.Add(-time.Hour)))
		r := newRig(t, db, c, f)
		if err := SetSnooze(context.Background(), db, &Snooze{RuleID: rule, DeviceID: "NOISY001", UntilMS: httpx.MilliTime(now.Add(4 * time.Hour).UnixMilli())}); err != nil {
			t.Fatal(err)
		}
		r.sweep(t)
		if got := alertRows(t, db); len(got) != 1 || got[0].device != "OTHER001" {
			t.Fatalf("alerts %+v, want OTHER001 alone", got)
		}
	})
}
