package alerts

import (
	"context"
	"sync"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// An offline device stays over its rule's limit for every sweep, once a
// minute. While its alert is in the cooldown the sweep leaves the
// console's write connection alone, so a lock another connection holds on
// the SQLite file doesn't park it (#1123). A device that newly goes over
// still raises its alert.
func TestSweepInTheCooldownLeavesTheWriterAlone(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := context.Background()
	addRule(t, db, "offline_duration", "gte", 60, nil)
	var mu sync.Mutex
	devices := []*goapi.Object{device("id", "off-2h", "online", false, "last_online", "2026-11-09T10:00:00Z")}
	list := func(context.Context) ([]*goapi.Object, error) { mu.Lock(); defer mu.Unlock(); return devices, nil }
	engine := New(Options{DB: db, Logger: &logLines{}, Devices: list})
	if err := engine.PeriodicCheckAt(ctx, sweepNow); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	if got := alertsIn(t, db); len(got) != 1 {
		t.Fatalf("alerts of the first sweep %+v, want one", got)
	}

	release := storetest.HoldFile(t, db)
	storetest.AtOnce(t, "a sweep in the cooldown", func() error { return engine.PeriodicCheckAt(ctx, sweepNow) })
	release()
	engine.Wait()

	mu.Lock()
	devices = append(devices, device("id", "off-1h", "online", false, "last_online", "2026-11-09T11:00:00Z"))
	mu.Unlock()
	if err := engine.PeriodicCheckAt(ctx, sweepNow); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	if got := alertsIn(t, db); len(got) != 2 || got[1].deviceID != "off-1h" {
		t.Fatalf("alerts %+v, want one more for off-1h", got)
	}
}
