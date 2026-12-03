package storetest

import "regexp"

// unitNames are the members Node named without the unit of the formats
// standard, and their API names now, where the value stayed the same.
var unitNames = map[string]string{
	"duration_secs":      "duration_seconds",
	"total_active_secs":  "total_active_seconds",
	"total_secs":         "total_seconds",
	"total_idle_secs":    "total_idle_seconds",
	"cooldown_secs":      "cooldown_seconds",
	"duration_min":       "duration_minutes",
	"grace_min":          "grace_minutes",
	"uptime_secs":        "uptime_seconds",
	"cpu_usage":          "cpu_percent",
	"memory_usage":       "memory_percent",
	"disk_usage":         "disk_percent",
	"compliance_rate":    "compliance_percent",
	"avg_latency":        "avg_latency_ms",
	"heartbeat_interval": "heartbeat_interval_seconds",
	"secondsLeft":        "remainingSeconds",
	"daysLeft":           "remainingDays",
	"artifact_size":      "artifact_size_bytes",
}

// requestUnitNames are the members of unitNames that a request of the
// console's own pages names too. A device's request keeps its names (the
// device protocol), so a body is renamed only with these.
var requestUnitNames = map[string]bool{"cooldown_secs": true, "duration_min": true, "grace_min": true}

// unitMember is a member of a JSON object, its name in group 2, also in
// JSON held as text (\"name\":), as a stored payload is.
var unitMember = regexp.MustCompile(`(\\?)"([A-Za-z_]+)\\?":`)

// UnitNames is a JSON text of Node with its members named as the API
// names them now (unitNames).
func UnitNames(body string) string { return renamed(body, nil) }

// RequestUnitNames is the body of a request of Node's console pages with
// its members named as the API reads them now (requestUnitNames).
func RequestUnitNames(body string) string { return renamed(body, requestUnitNames) }

func renamed(body string, only map[string]bool) string {
	return unitMember.ReplaceAllStringFunc(body, func(m string) string {
		parts := unitMember.FindStringSubmatch(m)
		escape, old := parts[1], parts[2]
		if name, ok := unitNames[old]; ok && (only == nil || only[old]) {
			return escape + `"` + name + escape + `":`
		}
		return m
	})
}
