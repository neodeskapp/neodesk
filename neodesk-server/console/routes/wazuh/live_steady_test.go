package wazuh_test

import "testing"

// The live tests wait for the fixture's agent to be steady by its log.
// Wazuh starts a new log at midnight UTC, so a job that runs across
// midnight sees a log without the agent's start line (#1033).
func TestAgentSteadyReadsALogThatRotatedAtMidnight(t *testing.T) {
	tail := []string{"1", "2026-12-09 00:08:10"}
	lines := func(now string, log ...string) []string {
		return append(append([]string{now}, log...), tail...)
	}
	started := "2026/12/08 23:50:02 wazuh-logcollector: INFO: Started (pid: 311)."
	connected := "2026/12/09 00:00:29 wazuh-agentd: INFO: (4102): Connected to the server ([10.0.0.10]:1514/tcp)."
	stopping := "2026/12/09 00:07:40 wazuh-agentd: INFO: Agent is restarting due to shared configuration changes."
	for _, c := range []struct {
		name string
		in   []string
		want bool
	}{
		{"started yesterday, the log rotated, quiet for a minute", lines("2026/12/09 00:08:18", connected), true},
		{"the same log, the connect too fresh", lines("2026/12/09 00:01:00", connected), false},
		{"a start and nothing after it", lines("2026/12/09 00:08:18", started), true},
		{"a stop after the start", lines("2026/12/09 00:08:50", started, stopping), false},
		{"a stop and no start in a rotated log", lines("2026/12/09 00:08:50", stopping), false},
		{"not connected", append(append([]string{"2026/12/09 00:08:18"}, connected), "0", "2026-12-09 00:08:10"), false},
		{"a stale keepalive", append(append([]string{"2026/12/09 00:08:18"}, connected), "1", "2026-12-09 00:06:00"), false},
		{"nothing to read", []string{"2026/12/09 00:08:18"}, false},
	} {
		if got := agentSteady(c.in); got != c.want {
			t.Errorf("%s: steady %v, want %v", c.name, got, c.want)
		}
	}
}
