package wazuh

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/encode"
)

// The neodesk_wazuh_* metrics: the requests each connection sent and how
// they ended, and how long its requests waited for its budget. Later
// parts add lag, imported alerts, agents by state and links.
var (
	eventsDesc = prometheus.NewDesc("neodesk_wazuh_events_total",
		"Event delivery attempts by connection, mode and result", []string{"connection", "mode", "result"}, nil)
	eventLagDesc = prometheus.NewDesc("neodesk_wazuh_event_lag_seconds",
		"Age of the most recently acknowledged Wazuh event", []string{"connection", "mode"}, nil)
	eventsWaitingDesc = prometheus.NewDesc("neodesk_wazuh_events_waiting",
		"Number of events waiting for delivery", []string{"connection"}, nil)
	oldestWaitingDesc = prometheus.NewDesc("neodesk_wazuh_oldest_waiting_seconds",
		"Time the oldest waiting delivery has spent in the queue, or zero when empty", []string{"connection"}, nil)
	encodeChecksDesc = prometheus.NewDesc("neodesk_wazuh_encode_check_failures_total",
		"Encoded events refused by the Wazuh field catalogue", nil, nil)
	loopbackStateDesc = prometheus.NewDesc("neodesk_wazuh_loopback_state",
		"Latest Wazuh heartbeat check result (pending, not_checked, not_sent, indexer_unreadable, not_found, or found)", []string{"connection", "state"}, nil)
	loopbackDelayDesc = prometheus.NewDesc("neodesk_wazuh_loopback_delay_seconds",
		"Elapsed time for the last Wazuh heartbeat check that found its event", []string{"connection"}, nil)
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
	events   map[requestKey]float64
	eventLag map[[2]string]float64
}

func newMetrics() *metrics {
	return &metrics{
		requests: map[requestKey]float64{}, waited: map[string]float64{}, limits: map[string]float64{},
		events: map[requestKey]float64{}, eventLag: map[[2]string]float64{},
	}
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

func (s *Service) countEvents(id, mode string, events []integrations.Event, attempts []integrations.Attempt, took time.Duration) {
	m := s.metrics
	now := s.o.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range attempts {
		result := "retry"
		switch {
		case a.Unattempted:
			continue
		case a.OK:
			result = "delivered"
			m.eventLag[[2]string{id, mode}] = max(0, now.Sub(events[i].OccurredAt.Time).Seconds())
		case a.Skipped:
			result = "skipped"
		case a.Final:
			result = "failed"
		}
		attempts[i].Duration = took / time.Duration(len(attempts))
		m.events[requestKey{id, mode, result}]++
	}
}

// Collector is the package's metrics for a Prometheus registry.
type Collector struct {
	m       *metrics
	service *Service
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- requestsDesc
	ch <- waitDesc
	ch <- waitingDesc
	ch <- limitedDesc
	ch <- eventsDesc
	ch <- eventLagDesc
	ch <- eventsWaitingDesc
	ch <- oldestWaitingDesc
	ch <- encodeChecksDesc
	ch <- loopbackStateDesc
	ch <- loopbackDelayDesc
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
	for k, n := range c.m.events {
		ch <- prometheus.MustNewConstMetric(eventsDesc, prometheus.CounterValue, n, k.connection, k.target, k.result)
	}
	for k, lag := range c.m.eventLag {
		ch <- prometheus.MustNewConstMetric(eventLagDesc, prometheus.GaugeValue, lag, k[0], k[1])
	}
	ch <- prometheus.MustNewConstMetric(encodeChecksDesc, prometheus.CounterValue, float64(encode.CheckFailures()))
	waiting := c.m.waiting
	c.m.mu.Unlock()
	if waiting != nil {
		for conn, n := range waiting() {
			ch <- prometheus.MustNewConstMetric(waitingDesc, prometheus.GaugeValue, float64(n), conn)
		}
	}
	c.collectLoopback(ch)
	c.collectEventBacklog(ch)
}

func (c *Collector) collectEventBacklog(ch chan<- prometheus.Metric) {
	if c.service == nil || c.service.o.DB == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rows, err := c.service.o.DB.Query(ctx, `SELECT c.id, COUNT(d.id), COALESCE(MIN(d.created_ms), 0)
		FROM wazuh_connections c LEFT JOIN integration_deliveries d
		ON d.target_id = c.id AND d.sink = 'wazuh' AND d.status = 'pending'
		GROUP BY c.id HAVING COUNT(d.id) > 0 OR MAX(c.event_enabled) = 1`)
	if err != nil {
		return
	}
	defer rows.Close()
	now := c.service.o.Now().UnixMilli()
	for rows.Next() {
		var id string
		var waiting, oldest int64
		if err := rows.Scan(&id, &waiting, &oldest); err != nil {
			return
		}
		age := 0.0
		if waiting > 0 {
			age = float64(max(0, now-oldest)) / 1000
		}
		ch <- prometheus.MustNewConstMetric(eventsWaitingDesc, prometheus.GaugeValue, float64(waiting), id)
		ch <- prometheus.MustNewConstMetric(oldestWaitingDesc, prometheus.GaugeValue, age, id)
	}
}

// The most recent check is shared by the cluster and survives a restart.
func (c *Collector) collectLoopback(ch chan<- prometheus.Metric) {
	if c.service == nil || c.service.o.DB == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rows, err := c.service.o.DB.Query(ctx, `SELECT id, event_loopback FROM wazuh_connections WHERE event_loopback <> ''`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, raw string
		var result LoopbackResult
		if rows.Scan(&id, &raw) != nil || json.Unmarshal([]byte(raw), &result) != nil {
			continue
		}
		ch <- prometheus.MustNewConstMetric(loopbackStateDesc, prometheus.GaugeValue, 1, id, result.State)
		if result.State == "found" {
			ch <- prometheus.MustNewConstMetric(loopbackDelayDesc, prometheus.GaugeValue, result.Delay, id)
		}
	}

}
