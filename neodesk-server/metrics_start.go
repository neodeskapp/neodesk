package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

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

// newConsoleMetrics is the console's own collector: its HTTP requests,
// sign-ins and jobs, and the runtime metrics, as the switches allow. nil
// with METRICS_ENABLED or METRICS_CONSOLE off: the console then has no
// /metrics.
func newConsoleMetrics(cfg *config.Config) *metrics.Collector {
	if !cfg.MetricsEnabled || !cfg.MetricsConsole {
		return nil
	}
	s := metricsSettings(cfg)
	s.Rendezvous, s.Relay, s.DB, s.Events = false, false, false, false
	return metrics.New(s)
}

// metricsAccess are the rules of every metrics endpoint that need no
// account.
func metricsAccess(cfg *config.Config) metrics.Access {
	return metrics.Access{Public: cfg.MetricsPublic, Allowlist: cfg.GetMetricsAllowlist(), Token: cfg.MetricsToken}
}

// nodeMetricsAddr is the address of a relay node's metrics listener:
// NODE_METRICS_PORT on every address, "" when it is unset, 0 or
// METRICS_ENABLED is off.
func nodeMetricsAddr(cfg *config.Config, getenv func(string) string) (string, error) {
	v := strings.TrimSpace(getenv("NODE_METRICS_PORT"))
	if v == "" || v == "0" || !cfg.MetricsEnabled {
		return "", nil
	}
	port, err := strconv.Atoi(v)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("NODE_METRICS_PORT=%q is not a port", v)
	}
	return fmt.Sprintf(":%d", port), nil
}

// newNodeMetrics is a relay node's collector: the relay's gauges and
// counters, the control connection, and the runtime and relay groups as
// their switches say.
func newNodeMetrics(cfg *config.Config) *metrics.Collector {
	s := metricsSettings(cfg)
	s.HTTP, s.Rendezvous, s.DB, s.Auth, s.Events, s.Jobs = false, false, false, false, false, false
	return metrics.New(s)
}

// serveNodeMetrics serves GET /metrics on addr behind access (a relay
// node has no accounts: callers it does not let in get 401) until ctx
// ends or stop is called.
func serveNodeMetrics(ctx context.Context, addr string, mc *metrics.Collector, access metrics.Access) (stop func(), err error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("metrics listener (NODE_METRICS_PORT) %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", access.Guard(mc.Handler()))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	log.Printf("Relay node: Prometheus metrics on %s/metrics", ln.Addr())
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("Relay node: metrics listener: %v", err)
		}
	}()
	stopped := context.AfterFunc(ctx, func() { srv.Close() })
	return func() {
		stopped()
		srv.Close()
	}, nil
}
