package metrics

import (
	"bytes"
	"sort"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// scrape parses what c writes.
func scrape(t *testing.T, c *Collector) map[string]*dto.MetricFamily {
	t.Helper()
	var buf bytes.Buffer
	if err := c.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(&buf)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, buf.String())
	}
	return families
}

// legacyFamily is a metric of the hand-written exposition before
// client_golang: dashboards built on it must keep working.
type legacyFamily struct {
	name, help string
	kind       dto.MetricType
	labels     string // label names of each series, comma separated, sorted
	series     int
}

// legacyFamilies is the hand-written exposition of 3.6.0, family by
// family. Do not change an entry: add new metrics elsewhere.
var legacyFamilies = []legacyFamily{
	{"neodesk_uptime_seconds", "Server uptime in seconds", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_total", "Total registered peers", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_online", "Currently online peers", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_degraded", "Peers in degraded state", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_critical", "Peers in critical state", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_offline", "Peers in offline state", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_banned", "Banned peers", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_udp", "Peers connected via UDP", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_tcp", "Peers connected via TCP", dto.MetricType_GAUGE, "", 1},
	{"neodesk_peers_ws", "Peers connected via WebSocket", dto.MetricType_GAUGE, "", 1},
	{"neodesk_registrations_total", "Total peer registrations", dto.MetricType_COUNTER, "", 1},
	{"neodesk_expired_total", "Total expired peers", dto.MetricType_COUNTER, "", 1},
	{"neodesk_relay_active_sessions", "Active relay sessions", dto.MetricType_GAUGE, "", 1},
	{"neodesk_relay_sessions_total", "Total relay sessions", dto.MetricType_COUNTER, "", 1},
	{"neodesk_bandwidth_throttle_hits_total", "Bandwidth throttle events", dto.MetricType_COUNTER, "", 1},
	{"neodesk_blocklist_entries", "Blocklist entry count", dto.MetricType_GAUGE, "", 1},
	{"neodesk_event_subscribers", "Active WebSocket event subscribers", dto.MetricType_GAUGE, "", 1},
	{"neodesk_audit_events_total", "Total audit events logged", dto.MetricType_COUNTER, "", 1},
	{"neodesk_client_api_dropped_total", "Client API calls (heartbeat, sysinfo) refused by a rate limit", dto.MetricType_COUNTER, "limit", 2},
	{"neodesk_billing_pending_relays", "Billing relay UUIDs awaiting pairing", dto.MetricType_GAUGE, "", 1},
	{"neodesk_goroutines", "Number of goroutines", dto.MetricType_GAUGE, "", 1},
	{"neodesk_memory_alloc_bytes", "Memory allocated (bytes)", dto.MetricType_GAUGE, "", 1},
	{"neodesk_memory_sys_bytes", "Memory obtained from OS (bytes)", dto.MetricType_GAUGE, "", 1},
}

func labelNames(m *dto.Metric) string {
	var names []string
	for _, l := range m.GetLabel() {
		names = append(names, l.GetName())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// The server keeps every metric of the hand-written exposition with its
// name, type, help text and labels.
func TestServerKeepsLegacyNames(t *testing.T) {
	c := NewCollector()
	c.SetServerState(func() ServerState { return ServerState{} })
	families := scrape(t, c)
	for _, want := range legacyFamilies {
		f, ok := families[want.name]
		if !ok {
			t.Errorf("%s is missing", want.name)
			continue
		}
		if f.GetType() != want.kind {
			t.Errorf("%s is a %v, was a %v", want.name, f.GetType(), want.kind)
		}
		if f.GetHelp() != want.help {
			t.Errorf("%s help %q, was %q", want.name, f.GetHelp(), want.help)
		}
		if len(f.GetMetric()) != want.series {
			t.Errorf("%s has %d series, had %d", want.name, len(f.GetMetric()), want.series)
		}
		for _, m := range f.GetMetric() {
			if got := labelNames(m); got != want.labels {
				t.Errorf("%s labels %q, were %q", want.name, got, want.labels)
			}
		}
	}
	drops := families["neodesk_client_api_dropped_total"]
	var limits []string
	for _, m := range drops.GetMetric() {
		limits = append(limits, m.GetLabel()[0].GetValue())
	}
	sort.Strings(limits)
	if strings.Join(limits, ",") != "address,device" {
		t.Errorf("neodesk_client_api_dropped_total limits %v, were address and device", limits)
	}
}

// The values come from the state function, read on every scrape.
func TestServerStateIsReadOnScrape(t *testing.T) {
	c := NewCollector()
	n := int64(0)
	c.SetServerState(func() ServerState {
		n++
		return ServerState{PeersTotal: 100 * n, PeersOnline: 42, RelaySessions: 200, PeersBanned: 3}
	})
	c.ClientAPIDropsDevice.Add(7)
	families := scrape(t, c)
	value := func(name string) float64 {
		m := families[name].GetMetric()[0]
		if m.GetGauge() != nil {
			return m.GetGauge().GetValue()
		}
		return m.GetCounter().GetValue()
	}
	if value("neodesk_peers_total") != 100 || value("neodesk_peers_online") != 42 ||
		value("neodesk_relay_sessions_total") != 200 || value("neodesk_peers_banned") != 3 {
		t.Errorf("values not taken from the state")
	}
	for _, m := range families["neodesk_client_api_dropped_total"].GetMetric() {
		if m.GetLabel()[0].GetValue() == "device" && m.GetCounter().GetValue() != 7 {
			t.Errorf("device drops %v, want 7", m.GetCounter().GetValue())
		}
	}
	if families = scrape(t, c); families["neodesk_peers_total"].GetMetric()[0].GetGauge().GetValue() != 200 {
		t.Errorf("the second scrape did not read the state again")
	}
}

func hasPrefix(families map[string]*dto.MetricFamily, prefix string) bool {
	for name := range families {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// METRICS_RUNTIME switches the standard Go and process collectors.
func TestRuntimeSwitch(t *testing.T) {
	on := scrape(t, New(Settings{Runtime: true}))
	for _, name := range []string{"go_goroutines", "go_gc_duration_seconds", "go_memstats_heap_alloc_bytes", "process_start_time_seconds"} {
		if _, ok := on[name]; !ok {
			t.Errorf("runtime on: %s is missing", name)
		}
	}
	off := scrape(t, New(Settings{}))
	if hasPrefix(off, "go_") || hasPrefix(off, "process_") {
		t.Errorf("runtime off still has go_* or process_* metrics")
	}
}

// Every target says which build runs.
func TestBuildInfo(t *testing.T) {
	families := scrape(t, New(Settings{Version: "3.6.1"}))
	f, ok := families["neodesk_build_info"]
	if !ok {
		t.Fatal("neodesk_build_info is missing")
	}
	m := f.GetMetric()[0]
	if m.GetGauge().GetValue() != 1 || labelNames(m) != "version" || m.GetLabel()[0].GetValue() != "3.6.1" {
		t.Errorf("neodesk_build_info = %v", m)
	}
}
