package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/metrics"
)

func metricsWorld(t *testing.T, access metrics.Access) (*world, *metrics.Collector) {
	t.Helper()
	mc := metrics.New(metrics.Settings{HTTP: true, Auth: true, Jobs: true, Version: "3.6.1"})
	w := newWorld(t, setup{options: func(o *Options) {
		o.Metrics = mc
		o.MetricsAccess = access
	}})
	return w, mc
}

// The console's /metrics: an account with metrics.view gets it, an
// account without gets 403, nobody signed in gets no metrics.
func TestConsoleMetricsNeedMetricsView(t *testing.T) {
	w, _ := metricsWorld(t, metrics.Access{})
	anon := w.agent().get("/metrics", "Accept", "text/plain")
	if anon.status == http.StatusOK || strings.Contains(anon.body, "neodesk_") {
		t.Fatalf("anonymous /metrics: %d %s", anon.status, anon.body)
	}
	// A scraper without credentials learns it needs them, instead of being
	// sent to the sign-in page (#635)
	if anon.status != http.StatusUnauthorized || !strings.HasPrefix(anon.header.Get("WWW-Authenticate"), "Bearer ") {
		t.Errorf("anonymous /metrics: %d %v, want 401 with WWW-Authenticate", anon.status, anon.header)
	}
	if res := w.agent().signIn("guest_issuer").get("/metrics", "Accept", "text/plain"); res.status != http.StatusForbidden {
		t.Errorf("guest issuer /metrics: %d, want 403", res.status)
	}
	res := w.agent().signIn("admin").get("/metrics", "Accept", "text/plain")
	if res.status != http.StatusOK || !strings.Contains(res.body, `neodesk_build_info{version="3.6.1"} 1`) {
		t.Errorf("admin /metrics: %d %s", res.status, res.body)
	}
}

// METRICS_IP_ALLOWLIST, METRICS_PUBLIC and METRICS_TOKEN let a scraper in
// without an account; a wrong token does not.
func TestConsoleMetricsOpenRules(t *testing.T) {
	cases := []struct {
		name   string
		access metrics.Access
		header []string
		want   bool
	}{
		{"allowlisted address", metrics.Access{Allowlist: []string{"127.0.0.1"}}, nil, true},
		{"other address", metrics.Access{Allowlist: []string{"192.0.2.1"}}, nil, false},
		{"public", metrics.Access{Public: true}, nil, true},
		{"token", metrics.Access{Token: "scrape-1"}, []string{"Authorization", "Bearer scrape-1"}, true},
		{"wrong token", metrics.Access{Token: "scrape-1"}, []string{"Authorization", "Bearer scrape-2"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, _ := metricsWorld(t, c.access)
			res := w.agent().get("/metrics", append([]string{"Accept", "text/plain"}, c.header...)...)
			if got := res.status == http.StatusOK && strings.Contains(res.body, "neodesk_build_info"); got != c.want {
				t.Errorf("served = %v (%d), want %v", got, res.status, c.want)
			}
		})
	}
}

// Without a collector (METRICS_CONSOLE or METRICS_ENABLED off) the
// console has no /metrics, whatever the rules say.
func TestConsoleMetricsOff(t *testing.T) {
	w := newWorld(t, setup{options: func(o *Options) { o.MetricsAccess = metrics.Access{Public: true} }})
	res := w.agent().signIn("admin").get("/metrics", "Accept", "text/plain")
	if strings.Contains(res.body, "neodesk_") {
		t.Errorf("/metrics without a collector: %d %s", res.status, res.body)
	}
}

// The console's listener counts its requests by route pattern.
func TestConsoleHTTPMetricsUseTheRoutePattern(t *testing.T) {
	w, mc := metricsWorld(t, metrics.Access{Public: true})
	front := httptest.NewServer(w.s.measured())
	defer front.Close()
	for _, path := range []string{"/api/system/info", "/api/devices/ABC123", "/api/devices/DEF456", "/metrics"} {
		resp, err := http.Get(front.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	var out strings.Builder
	if err := mc.WritePrometheus(&out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	if strings.Contains(body, "ABC123") {
		t.Errorf("a device ID is a label value:\n%s", body)
	}
	for _, want := range []string{`route="/api/system/info"`, `route="/metrics",status="2xx"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s:\n%s", want, body)
		}
	}
}
