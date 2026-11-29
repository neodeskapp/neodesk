package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/metrics"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
)

// bannedCounting counts the banned-count queries a scrape makes.
type bannedCounting struct {
	db.Database
	calls atomic.Int64
}

func (b *bannedCounting) GetBannedPeerCount() (int, error) {
	b.calls.Add(1)
	return b.Database.GetBannedPeerCount()
}

func scrapeMetrics(t *testing.T, h http.Handler) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.9:4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// A scrape reads the device counts from the map and does not query the
// database every time: the banned count is cached for bannedCountTTL.
func TestMetricsScrapeDoesNotQueryTheDatabaseEachTime(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MetricsPublic = true
	base := testSetupDB(t)
	defer base.Close()
	counting := &bannedCounting{Database: base}

	peers := peer.NewMap()
	peers.Put(&peer.Entry{ID: "ON1", LastReg: time.Now()})
	peers.Put(&peer.Entry{ID: "ON2", LastReg: time.Now()})
	peers.Put(&peer.Entry{ID: "OLD", LastReg: time.Now(), MissedBeats: config.CriticalThreshold})
	srv := New(cfg, counting, peers, nil, "1.0.0-test")
	srv.SetMetrics(metrics.NewCollector())
	h := srv.ListenerHandler()

	var body string
	for range 5 {
		body = scrapeMetrics(t, h)
	}
	if n := counting.calls.Load(); n != 1 {
		t.Errorf("5 scrapes queried the banned count %d times, want 1", n)
	}
	for _, want := range []string{"neodesk_peers_total 3", "neodesk_peers_online 2", "neodesk_peers_critical 1", "neodesk_peers_offline 0"} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("scrape lacks %q:\n%s", want, body)
		}
	}
}

// Without a collector (METRICS_ENABLED=off) /metrics is not found.
func TestMetricsOffIsNotFound(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MetricsPublic = true
	database := testSetupDB(t)
	defer database.Close()
	srv := New(cfg, database, peer.NewMap(), nil, "1.0.0-test")
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.9:4000"
	rec := httptest.NewRecorder()
	srv.ListenerHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /metrics without a collector = %d, want 404", rec.Code)
	}
}

// The API's listener lets METRICS_IP_ALLOWLIST reach /metrics without
// credentials and asks everyone else for them (401), on all three routes
// behind metricsGuard.
func TestMetricsAllowlistReachesTheGuard(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.MetricsAllowlist = "198.51.100.0/24"
	database := testSetupDB(t)
	defer database.Close()
	srv := New(cfg, database, peer.NewMap(), nil, "1.0.0-test")
	srv.SetMetrics(metrics.NewCollector())
	h := srv.ListenerHandler()
	for _, path := range []string{"/metrics", "/api/health/detail", "/api/server/stats"} {
		for _, c := range []struct {
			from string
			want int
		}{{"198.51.100.7:5000", http.StatusOK}, {"203.0.113.9:5000", http.StatusUnauthorized}} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.RemoteAddr = c.from
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Errorf("GET %s from %s = %d, want %d", path, c.from, rec.Code, c.want)
			}
		}
	}
}
