package renamed

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// answerNames are the names the formats standard renamed in answers (the
// release notes), with the request fields of Fields that are distinctive.
// Generic old names (size, timeout, duration, uptime, cpu, ...) are left
// out here: they are names of other fields too, and cpu_usage,
// memory_usage and disk_usage are the alert conditions' values.
var answerNames = []string{
	"duration_secs", "total_active_secs", "total_secs", "total_idle_secs", "cooldown_secs",
	"duration_min", "grace_min", "hold_grace_min", "uptime_secs", "compliance_rate", "avg_latency",
	"memory_alloc_mb", "memory_sys_mb", "avg_uptime_secs", "avg_beat_age_secs",
	"bandwidth_bytes_transferred", "relay_total_relayed", "total_relayed", "time_since_last_beat_secs",
	"memory_total_mb", "memory_used_mb", "max_bandwidth_mbps", "bandwidth_mbps", "bytes_up", "bytes_down",
	"daysLeft", "secondsLeft", "errorRate", "memTotal", "heapUsed", "heapTotal", "memoryUsage", "nodeUptime",
	"bytesTransferred", "net_rx_bps", "net_tx_bps", "avg_ram_mb", "conn_timeout_sec", "idle_lock_timeout",
	"max_session_duration", "heartbeat_interval", "bandwidth_kb", "max_kbps", "frame_loss", "artifact_size",
	"total_bytes_transferred", "tz_offset",
}

// stillUsed are old names that stay in a file on purpose, by file (or
// the folder it is in) and name, with the reason.
var stillUsed = map[string]string{
	// what a device sends (DEVICE-PROTOCOL.md, changes with the client in
	// part 6): the goldens hold the reports the cases send
	"neodesk-server/console/contract/testdata/golden/cases/activity-device duration_secs": "a device's activity report",
	"neodesk-server/console/contract/testdata/golden/cases/inventory-device uptime_secs":  "a device's telemetry",
	"web-ui/src/lib/devices/panel/MetricsTab.svelte duration_min":                         "a translation key",
	"web-ui/src/lib/devices/panel-logic.ts uptime_secs":                                   "the device's hardware report as it sent it",
}

// skipped are folders of goldens that hold the console's texts, whose
// keys are translation keys, not members of the API.
var skipped = []string{
	"neodesk-server/console/contract/testdata/golden/cases/console-strings",
	"neodesk-server/console/contract/testdata/golden/cases/i18n",
}

// TestOldNamesAreGone: no old name of the release notes is a member of
// openapi.json, an answer of the contract goldens or ndcli's commands, or
// a key or property of the web console, its unit and e2e tests, the SDKs
// and the bridges.
func TestOldNamesAreGone(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, n := range answerNames {
		names[n] = true
	}
	for _, f := range Fields {
		switch f.Old {
		case "size", "timeout", "duration":
		default:
			names[f.Old] = true
		}
	}
	alternatives := make([]string, 0, len(names))
	for n := range names {
		alternatives = append(alternatives, regexp.QuoteMeta(n))
	}
	sort.Strings(alternatives)
	list := strings.Join(alternatives, "|")
	// a member of JSON: "name": (also inside JSON held as text, \"name\":)
	jsonMember := regexp.MustCompile(`\\?"(` + list + `)\\?"\s*:`)
	// a key or a property in code: name: name?: .name ['name'] "name":
	codeMember := regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])(` + list + `)\??\s*:|\.(` + list + `)\b|\[['"](` + list + `)['"]\]|["'](` + list + `)["']\s*:`)

	var problems []string
	check := func(rel string, re *regexp.Regexp) {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			name := ""
			for _, g := range m[1:] {
				if g != "" {
					name = g
				}
			}
			if _, ok := stillUsed[rel+" "+name]; ok {
				continue
			}
			if _, ok := stillUsed[filepath.Dir(rel)+" "+name]; ok {
				continue
			}
			problems = append(problems, rel+": "+name)
		}
	}
	walk := func(dir string, ext []string, re *regexp.Regexp) {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "lang" || d.Name() == "__pycache__" || d.Name() == "dist" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			for _, dir := range skipped {
				if strings.HasPrefix(rel, dir+"/") {
					return nil
				}
			}
			for _, e := range ext {
				if strings.HasSuffix(path, e) {
					check(rel, re)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check("neodesk-server/openapi/openapi.json", jsonMember)
	check("neodesk-server/ndcli/commands.json", jsonMember)
	walk("neodesk-server/console/contract/testdata/golden", []string{".json"}, jsonMember)
	walk("web-ui/src", []string{".ts", ".svelte"}, codeMember)
	walk("web-ui/e2e", []string{".ts"}, codeMember)
	walk("web-ui/tests", []string{".ts"}, codeMember)
	walk("sdks", []string{".ts", ".py", ".mts", ".js"}, codeMember)
	walk("bridges", []string{".ts", ".py", ".go", ".js"}, codeMember)

	seen := map[string]int{}
	for _, p := range problems {
		seen[p]++
	}
	var lines []string
	for p, n := range seen {
		lines = append(lines, p+" ×"+strconv.Itoa(n))
	}
	sort.Strings(lines)
	if len(lines) > 0 {
		t.Errorf("%d places still use a renamed name:\n  %s", len(lines), strings.Join(lines, "\n  "))
	}
}
