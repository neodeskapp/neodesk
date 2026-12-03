package storetest

import "testing"

// TestUnitNamesJSONBMovesRenamedMembers: an object PostgreSQL ordered as
// jsonb has a renamed member where jsonb puts the longer name; an object
// in another order and an answer without old names stay as they are.
func TestUnitNamesJSONBMovesRenamedMembers(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"a":1,"total_secs":3,"daily_reports":1,"total_idle_secs":100}`,
			`{"a":1,"daily_reports":1,"total_seconds":3,"total_idle_seconds":100}`},
		{`[{"payload":{"x":"é\u2028\ud83d","total_secs":1.50,"zzzzzzzzzzzz":null}}]`,
			`[{"payload":{"x":"é\u2028\ud83d","zzzzzzzzzzzz":null,"total_seconds":1.50}}]`},
		{`{"zz":1,"total_secs":3,"a":2}`, `{"zz":1,"total_seconds":3,"a":2}`},
		{`{"b":1,"a":2}`, `{"b":1,"a":2}`},
	} {
		if got := UnitNamesJSONB(c.in); got != c.want {
			t.Errorf("UnitNamesJSONB(%s)\n got  %s\n want %s", c.in, got, c.want)
		}
	}
}
