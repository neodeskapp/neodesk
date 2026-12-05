package catalogue

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// The numbers of the field table are the fixed list of the plan (A1) and
// the schema version; every other field is a string.
func TestOnlyTheFixedListIsNumbers(t *testing.T) {
	var numbers []string
	for _, f := range Fields() {
		if f.Type == Number {
			numbers = append(numbers, f.Path)
		}
	}
	sort.Strings(numbers)
	want := []string{"neodesk.audit.seq", "neodesk.file.size", "neodesk.schema", "neodesk.session.duration_s",
		"neodesk.task.device_count", "neodesk.task.exit_code"}
	if strings.Join(numbers, " ") != strings.Join(want, " ") {
		t.Fatalf("numbers %v, want %v", numbers, want)
	}
}

func TestFieldTableIsWellFormed(t *testing.T) {
	paths := map[string]bool{}
	ecs := map[string]string{}
	blocks := map[string]bool{}
	for _, f := range Fields() {
		if paths[f.Path] {
			t.Errorf("%s twice", f.Path)
		}
		paths[f.Path] = true
		if f.Path != "integration" && !strings.HasPrefix(f.Path, "neodesk.") {
			t.Errorf("%s: outside the neodesk object", f.Path)
		}
		if f.Type != String && f.Type != Number {
			t.Errorf("%s: type %q", f.Path, f.Type)
		}
		if (len(f.Values) > 0 || f.Time) && f.Type != String {
			t.Errorf("%s: values or time on a number", f.Path)
		}
		if f.Description == "" || !strings.HasSuffix(f.Description, ".") {
			t.Errorf("%s: description %q is not a sentence", f.Path, f.Description)
		}
		if f.ECS != "" {
			if other, dup := ecs[f.ECS]; dup {
				t.Errorf("%s and %s both map to ECS %s", other, f.Path, f.ECS)
			}
			ecs[f.ECS] = f.Path
		}
		if i := strings.LastIndex(f.Path, "."); i > 0 {
			blocks[f.Path[:i]] = true
		}
	}
	// A block is never a field itself, or one of them would be dropped by
	// the indexer for being an object where a value was seen.
	for b := range blocks {
		if paths[b] {
			t.Errorf("%s is a field and a block", b)
		}
	}
	// The blocks the plan names are all there.
	for _, b := range []string{"event", "server", "org", "actor", "device", "session", "target_user", "alert",
		"ticket", "audit", "task", "signin", "file"} {
		if !blocks["neodesk."+b] {
			t.Errorf("block %s missing", b)
		}
	}
	if !paths["neodesk.link"] {
		t.Error("neodesk.link missing")
	}
}

// good is an event that passes; each case below breaks one thing of it.
func good() map[string]any {
	return map[string]any{
		"integration": "neodesk",
		"neodesk": map[string]any{
			"schema": 1,
			"event": map[string]any{"id": "e1", "type": "session.ended", "category": "session", "action": "session_ended",
				"outcome": "success", "severity": "info", "time": "2026-12-05T10:15:00.123Z", "origin": "server", "source": "neodesk"},
			"device":  map[string]any{"id": "123456789", "fields": map[string]any{"customer": "Acme", "warranty_until": "2027-01-31"}},
			"session": map[string]any{"id": "s1", "unattended": "no", "duration_s": 754},
			"link":    "https://desk.example.com/devices?open=123456789",
		},
	}
}

func line(t *testing.T, ev map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nd(ev map[string]any) map[string]any { return ev["neodesk"].(map[string]any) }

func TestCheck(t *testing.T) {
	if err := Check(line(t, good())); err != nil {
		t.Fatalf("good event refused: %v", err)
	}
	cases := []struct {
		name  string
		spoil func(ev map[string]any)
		want  string
	}{
		{"unknown field", func(ev map[string]any) { nd(ev)["device"].(map[string]any)["colour"] = "red" },
			"neodesk.device.colour: not in the field table"},
		{"unknown block", func(ev map[string]any) { nd(ev)["printer"] = map[string]any{"id": "1"} },
			"neodesk.printer: not a block"},
		{"unknown top-level key", func(ev map[string]any) { ev["timestamp"] = "x" }, "timestamp: not in the field table"},
		{"number as a string", func(ev map[string]any) { nd(ev)["session"].(map[string]any)["duration_s"] = "754" },
			"neodesk.session.duration_s: a string where a number belongs"},
		{"string as a number", func(ev map[string]any) { nd(ev)["device"].(map[string]any)["id"] = 123456789 },
			"neodesk.device.id: a number where a string belongs"},
		{"fraction", func(ev map[string]any) { nd(ev)["session"].(map[string]any)["duration_s"] = 1.5 },
			"neodesk.session.duration_s: 1.5 is not a whole number"},
		{"true for yes", func(ev map[string]any) { nd(ev)["session"].(map[string]any)["unattended"] = true },
			"neodesk.session.unattended: true or false where a string belongs"},
		{"other word for yes", func(ev map[string]any) { nd(ev)["session"].(map[string]any)["unattended"] = "true" },
			`neodesk.session.unattended: "true" is not one of yes, no`},
		{"null", func(ev map[string]any) { nd(ev)["link"] = nil }, "neodesk.link: null where a string belongs"},
		{"list", func(ev map[string]any) { nd(ev)["link"] = []string{"a"} }, "neodesk.link: a list where a string belongs"},
		{"block as a value", func(ev map[string]any) { nd(ev)["device"] = "pc-01" }, "neodesk.device: not in the field table"},
		{"value as a block", func(ev map[string]any) { nd(ev)["link"] = map[string]any{"href": "x"} },
			"neodesk.link: not a block"},
		{"missing required field", func(ev map[string]any) { delete(nd(ev)["event"].(map[string]any), "time") },
			"neodesk.event.time: missing"},
		{"missing schema", func(ev map[string]any) { delete(nd(ev), "schema") }, "neodesk.schema: missing"},
		{"other integration", func(ev map[string]any) { ev["integration"] = "github" },
			`integration: "github" is not one of neodesk`},
		{"time without zone", func(ev map[string]any) { nd(ev)["event"].(map[string]any)["time"] = "2026-12-05 10:15:00" },
			"is not an RFC 3339 time in UTC"},
		{"time not in UTC", func(ev map[string]any) {
			nd(ev)["event"].(map[string]any)["time"] = "2026-12-05T11:15:00.123+01:00"
		}, "is not an RFC 3339 time in UTC"},
		{"custom field key not a key", func(ev map[string]any) {
			nd(ev)["device"].(map[string]any)["fields"].(map[string]any)["Bad-Key"] = "x"
		}, "neodesk.device.fields.Bad-Key: not in the field table"},
		{"custom field as a number", func(ev map[string]any) {
			nd(ev)["device"].(map[string]any)["fields"].(map[string]any)["seats"] = 12
		}, "neodesk.device.fields.seats: a number where a string belongs"},
		{"line too long", func(ev map[string]any) {
			nd(ev)["event"].(map[string]any)["subject"] = strings.Repeat("x", MaxLine)
		}, "the limit is under 60000"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := good()
			c.spoil(ev)
			err := Check(line(t, ev))
			if err == nil {
				t.Fatal("passed")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q, want it to say %q", err, c.want)
			}
		})
	}
}

func TestCheckLineLimit(t *testing.T) {
	ev := good()
	base := len(line(t, ev))
	// A line of MaxLine-1 bytes passes, one of MaxLine bytes doesn't.
	nd(ev)["event"].(map[string]any)["subject"] = ""
	pad := MaxLine - 1 - len(line(t, ev))
	if pad <= 0 || base <= 0 {
		t.Fatal("bad padding")
	}
	nd(ev)["event"].(map[string]any)["subject"] = strings.Repeat("x", pad)
	if b := line(t, ev); len(b) != MaxLine-1 || Check(b) != nil {
		t.Fatalf("line of %d bytes: %v", len(b), Check(b))
	}
	nd(ev)["event"].(map[string]any)["subject"] = strings.Repeat("x", pad+1)
	if b := line(t, ev); len(b) != MaxLine || Check(b) == nil {
		t.Fatalf("line of %d bytes passed", len(b))
	}
}

func TestCheckRefusesWhatIsNotOneLine(t *testing.T) {
	ok := line(t, good())
	for name, b := range map[string][]byte{
		"two lines":   append(append(append([]byte{}, ok...), '\n'), ok...),
		"two objects": append(append([]byte{}, ok...), ok...),
		"a list":      []byte(`[1,2]`),
		"not JSON":    []byte(`neodesk: hello`),
		"null":        []byte(`null`),
	} {
		if err := Check(b); err == nil {
			t.Errorf("%s passed", name)
		}
	}
}
