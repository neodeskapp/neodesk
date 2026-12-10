package serverattestation

import "regexp"

// nodeNames are the attestation's members as the Node console named them,
// with their names since 4.0.0 (the vectors keep Node's).
var nodeNames = map[string]string{
	"badgeTitle":        "badge_title",
	"completedAt":       "completed_at",
	"cpuCount":          "cpu_count",
	"cpuPercent":        "cpu_percent",
	"diskBaselineHigh":  "disk_baseline_high",
	"diskPercent":       "disk_percent",
	"durationMs":        "duration_ms",
	"errorPercent":      "error_percent",
	"finalMetrics":      "final_metrics",
	"goStats":           "go_stats",
	"lastResult":        "last_result",
	"maxConnections":    "max_connections",
	"memPercent":        "mem_percent",
	"memTotalBytes":     "mem_total_bytes",
	"metricsHost":       "metrics_host",
	"probeLog":          "probe_log",
	"rampSteps":         "ramp_steps",
	"relayPort":         "relay_port",
	"relaySessions":     "relay_sessions",
	"signalConnections": "signal_connections",
	"signalPort":        "signal_port",
	"testedAt":          "tested_at",
	"thresholdPercent":  "threshold_percent",
	"tierLabel":         "tier_label",
	"tierLabels":        "tier_labels",
	"wsResolved":        "ws_resolved",
}

// withNewNames is a recorded text with the attestation's members named as
// since 4.0.0, word by word.
func withNewNames(raw []byte) []byte {
	return regexp.MustCompile(`[A-Za-z0-9_$]+`).ReplaceAllFunc(raw, func(w []byte) []byte {
		if to, ok := nodeNames[string(w)]; ok {
			return []byte(to)
		}
		return w
	})
}
