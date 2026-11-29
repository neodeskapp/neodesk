package main

import (
	"log"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/metrics"
)

// metricsSettings are the metric groups the configuration switches on.
func metricsSettings(cfg *config.Config) metrics.Settings {
	return metrics.Settings{
		Runtime:     cfg.MetricsRuntime,
		HTTP:        cfg.MetricsHTTP,
		Rendezvous:  cfg.MetricsRendezvous,
		Relay:       cfg.MetricsRelay,
		DB:          cfg.MetricsDB,
		Auth:        cfg.MetricsAuth,
		Events:      cfg.MetricsEvents,
		Jobs:        cfg.MetricsJobs,
		HTTPBuckets: cfg.GetMetricsHTTPBuckets(),
		Version:     Version,
	}
}

// newMetricsCollector is the server's collector, nil with
// METRICS_ENABLED=off: then no /metrics answers.
func newMetricsCollector(cfg *config.Config) *metrics.Collector {
	if !cfg.MetricsEnabled {
		log.Printf("Prometheus metrics are off (METRICS_ENABLED=off)")
		return nil
	}
	log.Printf("Prometheus metrics available at /metrics")
	return metrics.New(metricsSettings(cfg))
}
