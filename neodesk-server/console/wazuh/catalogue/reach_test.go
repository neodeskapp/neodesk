package catalogue

import (
	"bytes"
	"strings"
	"testing"
)

// Every vector reaches its own row's rule, the way the content pack's
// logtest expects it.
func TestReachFindsEveryVectorsRule(t *testing.T) {
	vectors := Vectors()
	if len(vectors) < 100 {
		t.Fatalf("only %d vectors", len(vectors))
	}
	for _, v := range vectors {
		got, err := Reach(v.Event)
		if err != nil {
			t.Fatalf("%s %s: %v", v.Kind, v.Key, err)
		}
		if got != v.Offset {
			r, _ := RowAt(got)
			t.Errorf("%s %s: reaches %d (%s %s), want %d", v.Kind, v.Key, got, r.Kind, r.Key, v.Offset)
		}
		r, ok := RowAt(got)
		if !ok || r.Key != v.Key || r.Kind != v.Kind {
			t.Errorf("%s %s: RowAt(%d) is %s %s", v.Kind, v.Key, got, r.Kind, r.Key)
		}
	}
}

func TestReachFallsBackToTheTypeRule(t *testing.T) {
	entry, _ := Lookup(Event, "audit.entry")
	failedRow, _ := Lookup(Event, "signin.failed")
	known, _ := Lookup(AuditAction, "role_changed")
	for _, c := range []struct {
		name   string
		line   []byte
		offset int
	}{
		{"unknown audit action", Sample(entry), entry.Offset},
		{"unknown sign-in action", Sample(failedRow), failedRow.Offset},
		{"known audit action", Sample(known), known.Offset},
		// role_changed sent as a sign-in reaches no rule of its own under
		// signin.failed: the type's rule
		{"action under another type", bytes.Replace(Sample(failedRow), []byte(NewerAction), []byte("role_changed"), -1), failedRow.Offset},
		// a category with no event type rule of that name ends at the
		// category rule
		{"unknown type", bytes.Replace(Sample(failedRow), []byte(`"type":"signin.failed"`), []byte(`"type":"signin.other"`), 1), 2},
	} {
		got, err := Reach(c.line)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.offset {
			t.Errorf("%s: reaches %d, want %d", c.name, got, c.offset)
		}
	}
	if _, ok := RowAt(2); ok {
		t.Error("RowAt gives a row for a category rule")
	}
}

func TestReachRefusesBadLines(t *testing.T) {
	entry, _ := Lookup(Event, "audit.entry")
	bad := bytes.Replace(Sample(entry), []byte(`"seq":4711`), []byte(`"seq":"4711"`), 1)
	if _, err := Reach(bad); err == nil || !strings.Contains(err.Error(), "neodesk.audit.seq") {
		t.Fatalf("a line that fails Check: %v", err)
	}
}

func TestOutcomeAndSeverity(t *testing.T) {
	for _, c := range []struct{ typ, action, want string }{
		{"signin.second_factor_required", "login_second_factor", "unknown"},
		{"signin.failed", "anything", "failure"},
		{"signin.locked_out", "login_locked_out", "failure"},
		{"audit.entry", "api_token_refused", "failure"},
		{"audit.entry", "audit_chain_broken", "failure"},
		{"audit.entry", "role_changed", "success"},
		{"session.started", "session_started", "success"},
	} {
		if got := Outcome(c.typ, c.action); got != c.want {
			t.Errorf("Outcome(%s, %s) = %s, want %s", c.typ, c.action, got, c.want)
		}
	}
	for level, want := range map[int]string{0: "info", 3: "info", 6: "info", 7: "warning", 9: "warning", 10: "critical", 15: "critical"} {
		if got := Severity(level); got != want {
			t.Errorf("Severity(%d) = %s, want %s", level, got, want)
		}
	}
}

// Wazuh takes the first child that matches and fails a negated match on
// a missing field; a tree with overlapping children shows both.
func TestWalkTakesTheFirstMatchingChild(t *testing.T) {
	root := Rule{Offset: 0, Parent: NoParent, Match: []Predicate{{Field: "integration", Value: "neodesk"}}}
	children := map[int][]Rule{0: {
		{Offset: 1, Parent: 0, Match: []Predicate{{Field: "a", Value: "x"}}},
		{Offset: 2, Parent: 0, Match: []Predicate{{Field: "b", Value: "y"}}},
		{Offset: 3, Parent: 0, Match: []Predicate{{Field: "missing", Value: "z", Negate: true}}},
	}}
	for _, c := range []struct {
		values map[string]string
		want   int
	}{
		{map[string]string{"integration": "neodesk", "a": "x", "b": "y"}, 1},
		{map[string]string{"integration": "neodesk", "b": "y"}, 2},
		// "missing" is not in the line: the negated predicate fails
		{map[string]string{"integration": "neodesk"}, 0},
		{map[string]string{"integration": "neodesk", "missing": "q"}, 3},
	} {
		got, err := walk(c.values, root, children)
		if err != nil || got != c.want {
			t.Errorf("%v: reaches %d (%v), want %d", c.values, got, err, c.want)
		}
	}
	if _, err := walk(map[string]string{"integration": "other"}, root, children); err == nil {
		t.Error("the root rule took another integration")
	}
}
