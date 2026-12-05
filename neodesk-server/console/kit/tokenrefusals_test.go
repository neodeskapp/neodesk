package kit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/authn"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// TestRefusedDeviceTokensLeaveATrace: every request with a wrong device
// token is counted; an address gets a log line a minute that says how
// many more there were; at the limit within the window the limit is told
// once, with the address, and once more in the next window. Before, a
// refused token left nothing anywhere (#861).
func TestRefusedDeviceTokensLeaveATrace(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		service, err := authn.New(authn.Options{DB: db, GoAPI: goapi.New(http.NotFoundHandler())})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		now := time.Unix(1_800_000_000, 0)
		var lines []string
		log := &Logger{level: "info", out: func(level, line string) { mu.Lock(); lines = append(lines, level+" "+line); mu.Unlock() }}
		counted := 0
		var limits []string
		refusals := NewTokenRefusals(log, func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
			func() { mu.Lock(); counted++; mu.Unlock() },
			func(_ context.Context, address string, n int) { mu.Lock(); limits = append(limits, address); mu.Unlock() })
		d := &Deps{Authn: service, TokenRefusals: refusals}
		h := d.RequireDeviceToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("a wrong token passed") }))
		send := func(ip string) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/api/probe/token", nil)
			r.RemoteAddr = ip + ":40000"
			r.Header.Set("Authorization", "Bearer wrong-token")
			h.ServeHTTP(w, Begin(r, httpx.TrustProxy{}, nil))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("answer %d", w.Code)
			}
		}
		for i := 0; i < DeviceTokenRefusalLimit+5; i++ {
			send("198.51.100.7")
		}
		send("203.0.113.9")
		// no token at all is not counted
		for i := 0; i < DeviceTokenRefusalLimit; i++ {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/api/probe/token", nil)
			r.RemoteAddr = "192.0.2.1:40000"
			h.ServeHTTP(w, Begin(r, httpx.TrustProxy{}, nil))
		}
		mu.Lock()
		if counted != DeviceTokenRefusalLimit+6 {
			t.Errorf("counted %d", counted)
		}
		if len(limits) != 1 || limits[0] != "198.51.100.7" {
			t.Errorf("limit told %v, want once for 198.51.100.7", limits)
		}
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "warn Refused a device token from 198.51.100.7: ") ||
			!strings.Contains(lines[1], "203.0.113.9") {
			t.Errorf("log lines %q, want one per address", lines)
		}
		now = now.Add(time.Minute)
		mu.Unlock()
		send("198.51.100.7")
		mu.Lock()
		if len(lines) != 3 || !strings.Contains(lines[2], "(14 more since the last line)") {
			t.Errorf("the next minute's line: %q", lines)
		}
		now = now.Add(DeviceTokenRefusalWindow)
		mu.Unlock()
		for i := 0; i < DeviceTokenRefusalLimit; i++ {
			send("198.51.100.7")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(limits) != 2 {
			t.Errorf("the next window told the limit %d times in all, want 2", len(limits))
		}
	})
}
