package metrics

import (
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The recorders of the server's internals. Each is nil while its group
// is off, and every method is safe to call on nil.

// RendezvousMetrics are the signal server's punch-hole and relay requests.
type RendezvousMetrics struct {
	requests *prometheus.CounterVec
	failures *prometheus.CounterVec
	duration *prometheus.HistogramVec
	// unmatched counts the close reports of older clients (no reference,
	// no binding) that fit no open session or several
	unmatched *prometheus.CounterVec
}

// Rendezvous request types (label "type").
const (
	RendezvousPunchHole = "punch_hole"
	RendezvousRelay     = "relay"
)

func newRendezvousMetrics(reg prometheus.Registerer) *RendezvousMetrics {
	m := &RendezvousMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_rendezvous_requests_total",
			Help: "Punch-hole and relay requests the signal server received, by type and transport",
		}, []string{"type", "transport"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_rendezvous_failures_total",
			Help: "Punch-hole and relay requests answered with a failure, by type and reason",
		}, []string{"type", "reason"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "neodesk_rendezvous_request_duration_seconds",
			Help:    "Time the signal server spends on a punch-hole or relay request until it is answered or forwarded",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}, []string{"type"}),
	}
	m.unmatched = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "neodesk_connection_reports_unmatched_total",
		Help: "Close reports of devices without a session reference that fit no open session (none) or several (several), so no session was ended",
	}, []string{"reason"})
	m.unmatched.WithLabelValues("none")
	m.unmatched.WithLabelValues("several")
	reg.MustRegister(m.requests, m.failures, m.duration, m.unmatched)
	return m
}

// UnmatchedClose counts a close report that ended no session: reason is
// "none" or "several" (db.SetUnmatchedCloseCounter).
func (m *RendezvousMetrics) UnmatchedClose(reason string) {
	if m == nil {
		return
	}
	m.unmatched.WithLabelValues(reason).Inc()
}

// Request counts a request of kind over transport ("udp", "tcp", "ws")
// and returns the function that ends its timing.
func (m *RendezvousMetrics) Request(kind, transport string) func() {
	if m == nil {
		return func() {}
	}
	m.requests.WithLabelValues(kind, transport).Inc()
	start := time.Now()
	return func() { m.duration.WithLabelValues(kind).Observe(time.Since(start).Seconds()) }
}

// Failure counts a request of kind answered with a failure; reason is a
// short lower-case word of a fixed set (the protocol's failure codes).
func (m *RendezvousMetrics) Failure(kind, reason string) {
	if m == nil {
		return
	}
	if reason == "" {
		reason = "unknown"
	}
	m.failures.WithLabelValues(kind, strings.ToLower(reason)).Inc()
}

// RelayMetrics are the bytes the relay carries and how long sessions last.
type RelayMetrics struct {
	bytes    prometheus.Counter
	sessions prometheus.Histogram
}

func newRelayMetrics(reg prometheus.Registerer) *RelayMetrics {
	m := &RelayMetrics{
		bytes: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "neodesk_relay_bytes_total",
			Help: "Bytes the relay carried, both directions, counted as they pass",
		}),
		sessions: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "neodesk_relay_session_duration_seconds",
			Help:    "How long relay sessions lasted, from pairing to the end",
			Buckets: []float64{1, 5, 15, 30, 60, 300, 900, 1800, 3600, 7200, 14400, 28800, 86400},
		}),
	}
	reg.MustRegister(m.bytes, m.sessions)
	return m
}

// Bytes adds n relayed bytes.
func (m *RelayMetrics) Bytes(n int) {
	if m != nil && n > 0 {
		m.bytes.Add(float64(n))
	}
}

// SessionEnded records a session that lasted d.
func (m *RelayMetrics) SessionEnded(d time.Duration) {
	if m != nil {
		m.sessions.Observe(d.Seconds())
	}
}

// DBMetrics are the database's query times and connection pool.
type DBMetrics struct {
	duration *prometheus.HistogramVec
	errors   *prometheus.CounterVec
	mu       sync.Mutex
	pools    []func() PoolStats
}

// PoolStats is a connection pool's state.
type PoolStats struct {
	Driver               string // "sqlite" or "postgres"
	InUse, Idle, MaxOpen int
}

var (
	poolConnsDesc = prometheus.NewDesc("neodesk_db_pool_connections",
		"Connections of the database pool, by state", []string{"driver", "state"}, nil)
	poolMaxDesc = prometheus.NewDesc("neodesk_db_pool_max_connections",
		"Most connections the database pool opens", []string{"driver"}, nil)
)

func newDBMetrics(reg prometheus.Registerer) *DBMetrics {
	m := &DBMetrics{
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "neodesk_db_query_duration_seconds",
			Help:    "Time of a database statement, by driver and operation: until its first result on SQLite, until its rows are read on PostgreSQL",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"driver", "op"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_db_query_errors_total",
			Help: "Database statements that failed, by driver",
		}, []string{"driver"}),
	}
	reg.MustRegister(m.duration, m.errors, dbPoolCollector{m})
	return m
}

// Query records a statement: op is "query" or "exec".
func (m *DBMetrics) Query(driver, op string, d time.Duration, failed bool) {
	if m == nil {
		return
	}
	m.duration.WithLabelValues(driver, op).Observe(d.Seconds())
	if failed {
		m.errors.WithLabelValues(driver).Inc()
	}
}

// AddPool reports a connection pool on every scrape.
func (m *DBMetrics) AddPool(stats func() PoolStats) {
	if m == nil || stats == nil {
		return
	}
	m.mu.Lock()
	m.pools = append(m.pools, stats)
	m.mu.Unlock()
}

type dbPoolCollector struct{ m *DBMetrics }

func (c dbPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- poolConnsDesc
	ch <- poolMaxDesc
}

func (c dbPoolCollector) Collect(ch chan<- prometheus.Metric) {
	c.m.mu.Lock()
	pools := append([]func() PoolStats(nil), c.m.pools...)
	c.m.mu.Unlock()
	for _, fn := range pools {
		st := fn()
		ch <- prometheus.MustNewConstMetric(poolConnsDesc, prometheus.GaugeValue, float64(st.InUse), st.Driver, "in_use")
		ch <- prometheus.MustNewConstMetric(poolConnsDesc, prometheus.GaugeValue, float64(st.Idle), st.Driver, "idle")
		ch <- prometheus.MustNewConstMetric(poolMaxDesc, prometheus.GaugeValue, float64(st.MaxOpen), st.Driver)
	}
}

// AuthMetrics are sign-ins and second-factor failures.
type AuthMetrics struct {
	logins       *prometheus.CounterVec
	twoFAFailure prometheus.Counter
	deviceTokens *prometheus.CounterVec
	rateLimited  *prometheus.CounterVec
}

// Sign-in results (label "result").
const (
	LoginSuccess = "success"
	LoginFailure = "failure"
	LoginLocked  = "locked"
)

func newAuthMetrics(reg prometheus.Registerer) *AuthMetrics {
	m := &AuthMetrics{
		logins: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_auth_logins_total",
			Help: "Sign-ins by result: success, failure (wrong credentials), locked (refused for too many failures)",
		}, []string{"result"}),
		twoFAFailure: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "neodesk_auth_2fa_failures_total",
			Help: "Second-factor codes that were refused",
		}),
		deviceTokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_auth_device_token_refusals_total",
			Help: "Device requests whose access token was refused (result refused: wrong, expired or unbound) or couldn't be looked up (result lookup_failed)",
		}, []string{"result"}),
		rateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_console_rate_limited_total",
			Help: "Requests to the console a rate limit refused with 429, by limiter",
		}, []string{"limiter"}),
	}
	m.deviceTokens.WithLabelValues("refused")
	m.deviceTokens.WithLabelValues("lookup_failed")
	for _, r := range []string{LoginSuccess, LoginFailure, LoginLocked} {
		m.logins.WithLabelValues(r)
	}
	reg.MustRegister(m.logins, m.twoFAFailure, m.deviceTokens, m.rateLimited)
	return m
}

// Login counts a sign-in with result LoginSuccess, LoginFailure or
// LoginLocked.
func (m *AuthMetrics) Login(result string) {
	if m != nil {
		m.logins.WithLabelValues(result).Inc()
	}
}

// DeviceTokenRefused counts a device request whose token was refused, or
// with failed true one whose token couldn't be looked up.
func (m *AuthMetrics) DeviceTokenRefused(failed bool) {
	if m == nil {
		return
	}
	if failed {
		m.deviceTokens.WithLabelValues("lookup_failed").Inc()
		return
	}
	m.deviceTokens.WithLabelValues("refused").Inc()
}

// RateLimited counts a console request a rate limit refused.
func (m *AuthMetrics) RateLimited(limiter string) {
	if m != nil {
		m.rateLimited.WithLabelValues(limiter).Inc()
	}
}

// TwoFactorFailure counts a refused second-factor code.
func (m *AuthMetrics) TwoFactorFailure() {
	if m != nil {
		m.twoFAFailure.Inc()
	}
}

// EventSource is an event bus's counts.
type EventSource interface {
	Published() int64
	DroppedSlow() int64
	DroppedCluster() int64
}

var (
	eventsPublishedDesc = prometheus.NewDesc("neodesk_events_published_total",
		"Events published on the server's event bus", nil, nil)
	eventsDroppedDesc = prometheus.NewDesc("neodesk_events_dropped_total",
		"Events dropped: for a subscriber too slow to take them, or because the queue to the other instances was full", []string{"reason"}, nil)
)

type eventsCollector struct{ src EventSource }

func (c eventsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- eventsPublishedDesc
	ch <- eventsDroppedDesc
}

func (c eventsCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(eventsPublishedDesc, prometheus.CounterValue, float64(c.src.Published()))
	ch <- prometheus.MustNewConstMetric(eventsDroppedDesc, prometheus.CounterValue, float64(c.src.DroppedSlow()), "slow_subscriber")
	ch <- prometheus.MustNewConstMetric(eventsDroppedDesc, prometheus.CounterValue, float64(c.src.DroppedCluster()), "cluster_queue")
}

// SetEventSource adds the event bus's counts (METRICS_EVENTS); a no-op
// while the group is off. Call it once.
func (c *Collector) SetEventSource(src EventSource) {
	if c == nil || !c.settings.Events || src == nil {
		return
	}
	c.reg.MustRegister(eventsCollector{src})
}

// JobMetrics are the background jobs' runs.
type JobMetrics struct {
	runs        *prometheus.CounterVec
	lastRun     *prometheus.GaugeVec
	lastSuccess *prometheus.GaugeVec
	lastOK      *prometheus.GaugeVec
	now         func() time.Time
}

func newJobMetrics(reg prometheus.Registerer) *JobMetrics {
	m := &JobMetrics{
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "neodesk_job_runs_total",
			Help: "Runs of background jobs, by job name and result",
		}, []string{"name", "result"}),
		lastRun: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "neodesk_job_last_run_timestamp_seconds",
			Help: "When the job last finished a run (Unix time)",
		}, []string{"name"}),
		lastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "neodesk_job_last_success_timestamp_seconds",
			Help: "When the job last finished a run without an error (Unix time)",
		}, []string{"name"}),
		lastOK: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "neodesk_job_last_run_success",
			Help: "1 when the job's last run succeeded, 0 when it failed",
		}, []string{"name"}),
		now: time.Now,
	}
	reg.MustRegister(m.runs, m.lastRun, m.lastSuccess, m.lastOK)
	return m
}

// Ran records a finished run of the job name; err nil is a success.
func (m *JobMetrics) Ran(name string, err error) {
	if m == nil {
		return
	}
	now := float64(m.now().UnixNano()) / 1e9
	m.lastRun.WithLabelValues(name).Set(now)
	if err != nil {
		m.runs.WithLabelValues(name, "failure").Inc()
		m.lastOK.WithLabelValues(name).Set(0)
		return
	}
	m.runs.WithLabelValues(name, "success").Inc()
	m.lastSuccess.WithLabelValues(name).Set(now)
	m.lastOK.WithLabelValues(name).Set(1)
}

// The recorders of a Collector, nil while their group is off.

func (c *Collector) Rendezvous() *RendezvousMetrics {
	if c == nil {
		return nil
	}
	return c.rendezvous
}

func (c *Collector) Relay() *RelayMetrics {
	if c == nil {
		return nil
	}
	return c.relay
}

func (c *Collector) DB() *DBMetrics {
	if c == nil {
		return nil
	}
	return c.db
}

func (c *Collector) Auth() *AuthMetrics {
	if c == nil {
		return nil
	}
	return c.auth
}

func (c *Collector) Jobs() *JobMetrics {
	if c == nil {
		return nil
	}
	return c.jobs
}
