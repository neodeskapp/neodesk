package wazuh

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	stateDevicesDesc  = prometheus.NewDesc("neodesk_wazuh_state_devices", "Devices with observed state by connection and kind", []string{"connection", "kind"}, nil)
	stateFindingsDesc = prometheus.NewDesc("neodesk_wazuh_vulnerability_findings", "Observed vulnerability findings by connection and severity", []string{"connection", "severity"}, nil)
	stateLagDesc      = prometheus.NewDesc("neodesk_wazuh_state_lag_seconds", "Age of the oldest observed device state by connection and kind", []string{"connection", "kind"}, nil)
	stateFailuresDesc = prometheus.NewDesc("neodesk_wazuh_state_sync_errors_total", "Device state sync runs with errors", []string{"connection", "kind"}, nil)
	stateReadsDesc    = prometheus.NewDesc("neodesk_wazuh_state_list_reads_total", "Device state list reads", []string{"connection", "list"}, nil)
	stateCacheDesc    = prometheus.NewDesc("neodesk_wazuh_state_list_cache_hits_total", "Device state list reads served by the cache", []string{"connection", "list"}, nil)
)

func (m *metrics) stateList(connection, kind string, hit bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := [2]string{connection, kind}
	if hit {
		m.stateCacheHits[key]++
	} else {
		m.stateLists[key]++
	}
}

func (c *Collector) collectDeviceState(ch chan<- prometheus.Metric) {
	if c.service == nil || c.service.o.DB == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := c.service.o.DB.Query(ctx, `SELECT connection_id, kind, COUNT(*), SUM(critical_count), SUM(high_count), MIN(observed_ms)
		FROM wazuh_device_state WHERE observed_ms > 0 GROUP BY connection_id, kind`)
	if err == nil {
		for rows.Next() {
			var conn, kind string
			var devices, critical, high, oldest int64
			if rows.Scan(&conn, &kind, &devices, &critical, &high, &oldest) != nil {
				break
			}
			ch <- prometheus.MustNewConstMetric(stateDevicesDesc, prometheus.GaugeValue, float64(devices), conn, kind)
			ch <- prometheus.MustNewConstMetric(stateLagDesc, prometheus.GaugeValue, max(0, c.service.o.Now().Sub(time.UnixMilli(oldest)).Seconds()), conn, kind)
			if kind == SyncVulnerabilities {
				ch <- prometheus.MustNewConstMetric(stateFindingsDesc, prometheus.GaugeValue, float64(critical), conn, "critical")
				ch <- prometheus.MustNewConstMetric(stateFindingsDesc, prometheus.GaugeValue, float64(high), conn, "high")
			}
		}
		rows.Close()
	}
	rows, err = c.service.o.DB.Query(ctx, `SELECT connection_id, kind, error_count FROM wazuh_syncs WHERE kind IN (?, ?, ?)`, SyncVulnerabilities, SyncSCA, SyncInventory)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var conn, kind string
		var n int64
		if rows.Scan(&conn, &kind, &n) == nil {
			ch <- prometheus.MustNewConstMetric(stateFailuresDesc, prometheus.CounterValue, float64(n), conn, kind)
		}
	}
}
