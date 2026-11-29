package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// NodeState is what a relay node's gauges and counters show, read on
// every scrape.
type NodeState struct {
	RelayActiveSessions, RelaySessions, ThrottleHits int64
	// Connected: the control connection to the central server is up
	Connected bool
}

var (
	nodeActiveDesc   = prometheus.NewDesc("neodesk_relay_active_sessions", "Active relay sessions", nil, nil)
	nodeSessionsDesc = prometheus.NewDesc("neodesk_relay_sessions_total", "Total relay sessions", nil, nil)
	nodeThrottleDesc = prometheus.NewDesc("neodesk_bandwidth_throttle_hits_total", "Bandwidth throttle events", nil, nil)
	nodeConnDesc     = prometheus.NewDesc("neodesk_node_connected", "1 while the relay node's control connection to the central server is up", nil, nil)
)

type nodeCollector struct {
	mu    sync.Mutex
	state func() NodeState
}

func (n *nodeCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- nodeActiveDesc
	ch <- nodeSessionsDesc
	ch <- nodeThrottleDesc
	ch <- nodeConnDesc
}

func (n *nodeCollector) Collect(ch chan<- prometheus.Metric) {
	n.mu.Lock()
	fn := n.state
	n.mu.Unlock()
	var st NodeState
	if fn != nil {
		st = fn()
	}
	connected := 0.0
	if st.Connected {
		connected = 1
	}
	ch <- prometheus.MustNewConstMetric(nodeActiveDesc, prometheus.GaugeValue, float64(st.RelayActiveSessions))
	ch <- prometheus.MustNewConstMetric(nodeSessionsDesc, prometheus.CounterValue, float64(st.RelaySessions))
	ch <- prometheus.MustNewConstMetric(nodeThrottleDesc, prometheus.CounterValue, float64(st.ThrottleHits))
	ch <- prometheus.MustNewConstMetric(nodeConnDesc, prometheus.GaugeValue, connected)
}

// SetNodeState adds a relay node's metrics, which state reads on every
// scrape. A second call replaces state. Safe on nil.
func (c *Collector) SetNodeState(state func() NodeState) {
	if c == nil {
		return
	}
	c.nodeOnce.Do(func() {
		c.node = &nodeCollector{}
		c.reg.MustRegister(c.node)
	})
	c.node.mu.Lock()
	c.node.state = state
	c.node.mu.Unlock()
}
