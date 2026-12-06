package securityalerts

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/authn"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// TestItemsAreToldOnceTheirEventIsQueued: a new device is told to the
// integrations once, and again on the next sweep when telling failed; a
// join request only once it has waited an hour and still waits, with how
// long; a request decided before that, and a failed sign-in, never.
func TestItemsAreToldOnceTheirEventIsQueued(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		prepare(t, db)
		peersTable(t, db)
		c := &clock{t: start}
		var mu sync.Mutex
		var told []integrations.Security
		fail := true
		waiting := []Item{{Key: "req-1", Label: "LAN-WAIT", Detail: "720000002", At: start}, {Key: "req-2", Label: "LAN-GONE", Detail: "720000003", At: start}}
		s := newService(db, c, &fakeMail{ready: true}, nil, func(o *Options) {
			o.NewDevices = PeersSince(db)
			o.JoinRequests = func(context.Context) ([]Item, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]Item(nil), waiting...), nil
			}
			o.Tell = func(_ context.Context, kind string, it Item, waited time.Duration) error {
				sec, ok := Security(kind, it, waited)
				if !ok {
					t.Errorf("kind %s told", kind)
				}
				mu.Lock()
				defer mu.Unlock()
				if fail && kind == KindNewDevice {
					fail = false
					return errors.New("the queue is down")
				}
				told = append(told, sec)
				return nil
			}
		})
		addPeer(t, db, "720000001", "OFFICE-PC", start)
		s.Sweep(context.Background()) // telling the device fails
		c.set(start.Add(time.Minute))
		s.Sweep(context.Background())
		ctx := context.Background()
		for i := 0; i < 3; i++ {
			s.FailedSignIns(ctx, authn.FailureLimit{Address: "198.51.100.7", Failures: int64(10 + i), WindowMinutes: 15})
		}
		mu.Lock()
		if len(told) != 1 || told[0].Type != integrations.SecurityNewDevice || told[0].DeviceID != "720000001" || told[0].Subject != "OFFICE-PC" {
			t.Fatalf("after two sweeps: %+v, want the device once", told)
		}
		// the second request is decided before its hour is up
		waiting = waiting[:1]
		mu.Unlock()
		c.set(start.Add(59 * time.Minute))
		s.Sweep(ctx)
		mu.Lock()
		if len(told) != 1 {
			t.Fatalf("a join request was told before its hour: %+v", told)
		}
		mu.Unlock()
		c.set(start.Add(62 * time.Minute))
		s.Sweep(ctx)
		s.Sweep(ctx)
		mu.Lock()
		defer mu.Unlock()
		if len(told) != 2 {
			t.Fatalf("told %+v, want the device and the waiting request once each", told)
		}
		j := told[1]
		if j.Type != integrations.SecurityJoinRequestWaiting || j.ClaimedID != "720000002" || j.DeviceID != "" || j.WaitingS != 62*60 {
			t.Errorf("join request: %+v", j)
		}
	})
}

// TestItemsFromBeforeTheColumnAreNotTold: items noted before the told
// column existed count as told.
func TestItemsFromBeforeTheColumnAreNotTold(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		mustExec(t, db, `CREATE TABLE security_alert_items (id `+db.Pick("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")+`,
			kind TEXT NOT NULL, item_key TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
			created_ms `+db.Pick("INTEGER", "BIGINT")+` NOT NULL, sent_ms `+db.Pick("INTEGER", "BIGINT")+`)`)
		mustExec(t, db, `INSERT INTO security_alert_items (kind, item_key, label, detail, created_ms) VALUES ('new_device', 'old', 'OLD-PC', '700000009', 1)`)
		if err := Ensure(ctx, db); err != nil {
			t.Fatal(err)
		}
		var told int64
		if err := db.QueryRow(ctx, `SELECT told_ms FROM security_alert_items WHERE item_key = 'old'`).Scan(&told); err != nil || told != 1 {
			t.Fatalf("told_ms %d %v, want the created time", told, err)
		}
	})
}

func mustExec(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}
