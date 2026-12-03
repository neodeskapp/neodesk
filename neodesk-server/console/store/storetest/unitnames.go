package storetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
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

// UnitNamesJSONB is UnitNames for an answer of PostgreSQL that holds
// jsonb: jsonb orders an object's members by the length of their names,
// then by their bytes, so a member that got a longer name moves. An object
// with a renamed member whose other members are in that order is ordered
// again; every other object keeps its order.
func UnitNamesJSONB(body string) string {
	renamed := UnitNames(body)
	if renamed == body {
		return body
	}
	dec := json.NewDecoder(strings.NewReader(renamed))
	dec.UseNumber()
	v, err := orderedValue(dec)
	if err != nil {
		return renamed
	}
	var b strings.Builder
	if writeOrdered(&b, v) != nil {
		return renamed
	}
	return b.String()
}

type member struct {
	name  string
	value any
}

type object []member

func orderedValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '[' {
			list := []any{}
			for dec.More() {
				v, err := orderedValue(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err := dec.Token()
			return list, err
		}
		obj := object{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := orderedValue(dec)
			if err != nil {
				return nil, err
			}
			obj = append(obj, member{key.(string), v})
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return jsonbOrdered(obj), nil
	}
	return tok, nil
}

// jsonbOrdered orders obj as jsonb does when it has a renamed member and
// its other members are in jsonb order already.
func jsonbOrdered(obj object) object {
	newNames := map[string]bool{}
	for _, name := range unitNames {
		newNames[name] = true
	}
	var others object
	hasRenamed := false
	for _, m := range obj {
		if newNames[m.name] {
			hasRenamed = true
		} else {
			others = append(others, m)
		}
	}
	if !hasRenamed || len(others) < 2 || !slices.IsSortedFunc(others, jsonbCompare) {
		return obj
	}
	sorted := slices.Clone(obj)
	slices.SortStableFunc(sorted, jsonbCompare)
	return sorted
}

func jsonbCompare(a, b member) int {
	if len(a.name) != len(b.name) {
		return len(a.name) - len(b.name)
	}
	return strings.Compare(a.name, b.name)
}

func writeOrdered(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case object:
		b.WriteByte('{')
		for i, m := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, m.name); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeOrdered(b, m.value); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeOrdered(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case string:
		return writeString(b, t)
	case json.Number:
		b.WriteString(t.String())
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case nil:
		b.WriteString("null")
	default:
		return fmt.Errorf("storetest: %T in JSON", v)
	}
	return nil
}

// writeString writes s as JSON.stringify does: only quotes, backslashes
// and control characters escaped.
func writeString(b *strings.Builder, s string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	out = strings.NewReplacer(`\u2028`, "\u2028", `\u2029`, "\u2029").Replace(out)
	b.WriteString(out)
	return nil
}
