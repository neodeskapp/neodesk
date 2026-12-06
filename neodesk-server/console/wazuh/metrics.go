package wazuh

import (
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The neodesk_wazuh_* metrics: the requests each connection sent and how
// they ended, and how long its requests waited for its budget. Later
// parts add lag, imported alerts, agents by state and links.
var (
	requestsDesc = prometheus.NewDesc("neodesk_wazuh_requests_total",
		"Requests to Wazuh by connection, target (api or indexer) and result (ok, partial, failed, denied, rate_limited, error)",
		[]string{"connection", "target", "result"}, nil)
	limitedDesc = prometheus.NewDesc("neodesk_wazuh_rate_limited_total",
		"Times Wazuh answered 429 to a connection, which then sent nothing for the rest of Wazuh's minute", []string{"connection"}, nil)
	waitDesc = prometheus.NewDesc("neodesk_wazuh_budget_wait_seconds_total",
		"Time requests to Wazuh waited for their connection's request budget", []string{"connection"}, nil)
	waitingDesc = prometheus.NewDesc("neodesk_wazuh_budget_waiting_requests",
		"Requests to Wazuh waiting for their connection's request budget now", []string{"connection"}, nil)
)

// Results of a request in neodesk_wazuh_requests_total.
const (
	ResultOK      = "ok"      // answered, everything done
	ResultPartial = "partial" // Wazuh did some of it (error 2)
	ResultFailed  = "failed"  // Wazuh did none of it (error 1, or another status)
	ResultDenied  = "denied"  // 401 or 403
	// ResultRateLimited: 429, Wazuh's limit for all its users was hit
	ResultRateLimited = "rate_limited"
	ResultError       = "error" // no answer: network, TLS, timeout
)

type requestKey struct{ connection, target, result string }

// metrics counts in memory; the collector reads it on every scrape.
type metrics struct {
	mu       sync.Mutex
	requests map[requestKey]float64
	waited   map[string]float64
	limits   map[string]float64
	waiting  func() map[string]int
}

func newMetrics() *metrics {
	return &metrics{requests: map[requestKey]float64{}, waited: map[string]float64{}, limits: map[string]float64{}}
}

func (m *metrics) request(connection, target, result string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[requestKey{connection, target, result}]++
}

func (m *metrics) wait(connection string, d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.waited[connection] += d.Seconds()
}

func (m *metrics) limited(connection string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.limits[connection]++
}

// Collector is the package's metrics for a Prometheus registry.
type Collector struct{ m *metrics }

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- requestsDesc
	ch <- waitDesc
	ch <- waitingDesc
	ch <- limitedDesc
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.m.mu.Lock()
	keys := make([]requestKey, 0, len(c.m.requests))
	for k := range c.m.requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.connection != b.connection {
			return a.connection < b.connection
		}
		if a.target != b.target {
			return a.target < b.target
		}
		return a.result < b.result
	})
	for _, k := range keys {
		ch <- prometheus.MustNewConstMetric(requestsDesc, prometheus.CounterValue, c.m.requests[k], k.connection, k.target, k.result)
	}
	for conn, s := range c.m.waited {
		ch <- prometheus.MustNewConstMetric(waitDesc, prometheus.CounterValue, s, conn)
	}
	for conn, n := range c.m.limits {
		ch <- prometheus.MustNewConstMetric(limitedDesc, prometheus.CounterValue, n, conn)
	}
	waiting := c.m.waiting
	c.m.mu.Unlock()
	if waiting != nil {
		for conn, n := range waiting() {
			ch <- prometheus.MustNewConstMetric(waitingDesc, prometheus.GaugeValue, float64(n), conn)
		}
	}
}
