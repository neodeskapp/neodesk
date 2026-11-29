package kit

// MetricsSettings are the server's Prometheus metrics settings as the
// server read them at its start (console.Options.MetricsSettings). The
// settings page shows them read-only (GET /api/settings/metrics): every
// one is an environment variable that takes a restart.
type MetricsSettings struct {
	// Enabled is METRICS_ENABLED: off, no /metrics answers anywhere.
	Enabled bool
	// Console is METRICS_CONSOLE: the console's own /metrics.
	Console bool
	// Settings are the variables in the order the page lists them.
	Settings []MetricsSetting
	// APIPort is the server's API port, where /metrics answers unless
	// Listen names another address.
	APIPort int
	// Listen is the address of the separate metrics listener
	// (METRICS_LISTEN as the server listens on it), "" for none.
	Listen string
	// ConsoleAddr is the console's port and whether it serves HTTPS
	// there, once it listens. The console sets it when it is nil.
	ConsoleAddr func() (port int, https bool)
}

// MetricsSetting is one variable of the metrics settings.
type MetricsSetting struct {
	// Key names the setting in the answer: enabled, runtime, http, ...
	Key string
	// EnvVar is the variable that sets it.
	EnvVar string
	// Value is the value in force; for METRICS_TOKEN only whether it is
	// set, never the token.
	Value any
	// Default is the built-in default.
	Default any
	// FromEnv says the environment set the value.
	FromEnv bool
}
