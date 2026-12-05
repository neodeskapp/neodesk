package catalogue

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// failed matches the audit actions and event types that describe
// something that did not go through.
var failed = regexp.MustCompile(`(^|_)(failed|refused|denied|rejected|blocked|banned_device|locked_out|ratelimited|error|unavailable|unproved|not_taken|interrupted)($|_)`)

// Sample is a row's event as NeoDesk sends it, one line of JSON in the
// field table's form: the blocks an event of its type carries, filled
// with made-up values. The content pack's tests send it to Wazuh and
// expect the row's rule.
func Sample(r Row) []byte {
	action := strings.ReplaceAll(r.Key, ".", "_")
	if r.Kind == AuditAction {
		action = r.Key
	}
	outcome := "success"
	if failed.MatchString(action) {
		outcome = "failure"
	}
	severity := "info"
	switch {
	case r.Level >= 10:
		severity = "critical"
	case r.Level >= 7:
		severity = "warning"
	}
	ev := map[string]any{
		"id":       fmt.Sprintf("0193a5b0-7e1c-7000-8000-%012d", r.Offset),
		"type":     r.Type,
		"category": string(r.Category),
		"action":   action,
		"outcome":  outcome,
		"severity": severity,
		"time":     "2026-12-05T10:15:00.123Z",
		"origin":   "server",
		"source":   "neodesk",
		"subject":  r.Description,
	}
	nd := map[string]any{
		"schema": 1,
		"event":  ev,
		"server": map[string]any{"name": "NeoDesk", "url": "https://desk.example.com", "version": "4.0.0", "instance": "nd-1"},
		"link":   "https://desk.example.com/security-audit",
	}
	device := map[string]any{"id": "123456789", "name": "pc-01", "os": "windows",
		"link": "https://desk.example.com/devices?open=123456789"}
	actor := map[string]any{"id": "7", "name": "olga", "kind": "account", "ip": "198.51.100.7"}
	switch family, _, _ := strings.Cut(r.Type, "."); family {
	case "audit", "signin":
		nd["actor"] = actor
		nd["audit"] = map[string]any{
			"seq":       4711,
			"hash":      strings.Repeat("ab", 32),
			"prev_hash": strings.Repeat("cd", 32),
			"action":    r.Key,
			"details":   r.Description,
		}
		if family == "signin" {
			nd["signin"] = map[string]any{"method": "password", "channel": "console"}
		}
	case "session":
		nd["device"] = device
		s := map[string]any{"id": "0193a5b0-0000-7000-8000-000000000001", "kind": "remote", "transport": "relay",
			"unattended": "no", "from_id": "987654321", "from_name": "Olga Operator", "from_ip": "198.51.100.7"}
		if r.Key == "session.ended" {
			s["duration_s"] = 754
		}
		nd["session"] = s
	case "device", "help_request", "chat":
		nd["device"] = device
	case "alert":
		nd["device"] = device
		nd["alert"] = map[string]any{"id": "42", "rule_id": "3", "rule_name": "CPU above 90 %", "severity": "warning",
			"state": "raised", "message": "CPU at 97 % for 10 minutes"}
	case "ticket":
		nd["device"] = device
		nd["ticket"] = map[string]any{"id": "118", "title": "Printer broken", "status": "open", "priority": "normal",
			"origin": "console"}
	case "workflow":
		nd["task"] = map[string]any{"id": "9", "kind": "workflow", "name": "Nightly checks"}
	case "quick_support":
		nd["device"] = device
		nd["session"] = map[string]any{"id": "0193a5b0-0000-7000-8000-000000000002", "from_name": "Olga Operator", "rating": "5"}
	case "webhook":
		nd["actor"] = actor
	}
	b, err := json.Marshal(map[string]any{"integration": "neodesk", "neodesk": nd})
	if err != nil {
		panic(err)
	}
	return b
}
