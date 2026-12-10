package storetest

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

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
	"secondsLeft":        "remaining_seconds",
	"daysLeft":           "remaining_days",
	"artifact_size":      "artifact_size_bytes",
	"expires_in":         "expires_in_seconds",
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

// UnitNamesJSONB is UnitNames for an answer of PostgreSQL that holds
// jsonb: jsonb orders an object's members by the length of their names,
// then by their bytes, so a member that got a longer name moves. An object
// with a renamed member whose other members are in that order is ordered
// again; everything else keeps its text byte for byte.
func UnitNamesJSONB(body string) string {
	renamed := UnitNames(body)
	if renamed == body {
		return body
	}
	out, err := jsonbOrdered([]byte(renamed))
	if err != nil {
		return renamed
	}
	return string(out)
}

type member struct {
	name  string
	value []byte
}

// jsonbOrdered is raw JSON with its objects ordered as UnitNamesJSONB
// says; names and values are written as they came.
func jsonbOrdered(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if raw[0] == '[' {
		out.WriteByte('[')
		for i := 0; dec.More(); i++ {
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return nil, err
			}
			ordered, err := jsonbOrdered(elem)
			if err != nil {
				return nil, err
			}
			if i > 0 {
				out.WriteByte(',')
			}
			out.Write(ordered)
		}
		out.WriteByte(']')
		return out.Bytes(), nil
	}
	var members []member
	for dec.More() {
		start := dec.InputOffset()
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name := bytes.TrimLeft(raw[start:dec.InputOffset()], ", \t\n\r")
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		ordered, err := jsonbOrdered(value)
		if err != nil {
			return nil, err
		}
		members = append(members, member{name: key.(string), value: append(append([]byte{}, name...), append([]byte{':'}, ordered...)...)})
	}
	if renamedOutOfOrder(members) {
		slices.SortStableFunc(members, jsonbCompare)
	}
	out.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(m.value)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// renamedOutOfOrder says whether members has a renamed member and its
// other members are in jsonb order.
func renamedOutOfOrder(members []member) bool {
	newNames := map[string]bool{}
	for _, name := range unitNames {
		newNames[name] = true
	}
	var others []member
	hasRenamed := false
	for _, m := range members {
		if newNames[m.name] {
			hasRenamed = true
		} else {
			others = append(others, m)
		}
	}
	return hasRenamed && len(others) >= 2 && slices.IsSortedFunc(others, jsonbCompare)
}

func jsonbCompare(a, b member) int {
	if len(a.name) != len(b.name) {
		return len(a.name) - len(b.name)
	}
	return strings.Compare(a.name, b.name)
}
