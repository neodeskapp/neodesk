package securityalerts

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/authn"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// TestNewItemsBecomeSecurityEvents: a new device, a waiting join request
// and a lockout are told once each when they are noted, not again with
// the next sweep or the next failure in the window, and turn into the
// integrations' security events with the device, the account or the
// address and the count.
func TestNewItemsBecomeSecurityEvents(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		prepare(t, db)
		peersTable(t, db)
		c := &clock{t: start}
		var mu sync.Mutex
		var told []integrations.Security
		s := newService(db, c, &fakeMail{ready: true}, nil, func(o *Options) {
			o.NewDevices = PeersSince(db)
			o.JoinRequests = func(context.Context) ([]Item, error) {
				return []Item{{Key: "req-1", Label: "LAN-WAIT", Detail: "720000002"}}, nil
			}
			o.OnNew = func(_ context.Context, kind string, it Item) {
				sec, ok := Security(kind, it)
				if !ok {
					t.Errorf("kind %s has no security event", kind)
				}
				mu.Lock()
				told = append(told, sec)
				mu.Unlock()
			}
		})
		addPeer(t, db, "720000001", "OFFICE-PC", start)
		sweepUntil(s, c, start.Add(5*time.Minute))
		ctx := context.Background()
		for i := 0; i < 3; i++ {
			s.FailedSignIns(ctx, authn.FailureLimit{Address: "198.51.100.7", Failures: int64(10 + i), WindowMinutes: 15})
		}
		mu.Lock()
		defer mu.Unlock()
		if len(told) != 3 {
			t.Fatalf("told %+v, want the device, the request and the address once each", told)
		}
		byType := map[integrations.Type]integrations.Security{}
		for _, sec := range told {
			byType[sec.Type] = sec
		}
		if d := byType[integrations.SecurityNewDevice]; d.DeviceID != "720000001" || d.Subject != "OFFICE-PC" {
			t.Errorf("new device: %+v", d)
		}
		if j := byType[integrations.SecurityJoinRequestWaiting]; j.DeviceID != "720000002" || j.Subject != "LAN-WAIT" {
			t.Errorf("join request: %+v", j)
		}
		if l := byType[integrations.SecuritySignInLockout]; l.Address != "198.51.100.7" || l.Count != 10 || l.Account != "" || l.Reason != "address" {
			t.Errorf("lockout: %+v", l)
		}
	})
}
