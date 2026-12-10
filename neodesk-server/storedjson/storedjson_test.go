package storedjson

import "testing"

// TestRenameFindsMembersHoweverSpaced: a member is renamed and its number
// scaled with or without spaces around the colon, at any depth; a string
// holding an old name, the order and the other values stay.
func TestRenameFindsMembersHoweverSpaced(t *testing.T) {
	changes := map[string]Change{
		"max_session_duration": {Name: "max_session_duration_minutes"},
		"errorRate":            {Name: "errorPercent", Factor: 100},
	}
	for _, c := range []struct{ in, want string }{
		{`{"max_session_duration": 480, "mode" : "attended"}`, `{"max_session_duration_minutes":480,"mode":"attended"}`},
		{`{"z":[{"errorRate" :0.25,"note":"errorRate"}],"a":null}`, `{"z":[{"errorPercent":25,"note":"errorRate"}],"a":null}`},
		{`{"errorRate": null}`, `{"errorPercent":null}`},
	} {
		got, changed, err := Rename(c.in, changes)
		if err != nil || !changed || got != c.want {
			t.Errorf("Rename(%s) = %s, %v, %v; want %s", c.in, got, changed, err, c.want)
		}
	}
	for _, in := range []string{`{"mode": "attended"}`, `"max_session_duration"`, `[1, 2]`} {
		if got, changed, err := Rename(in, changes); err != nil || changed || got != in {
			t.Errorf("Rename(%s) = %s, %v, %v; want it unchanged", in, got, changed, err)
		}
	}
	if _, _, err := Rename(`{"max_session_duration": `, changes); err == nil {
		t.Error("broken JSON gave no error")
	}
}

// TestRenameKeepsTheNewNameWhenBothAreThere: an object that holds a member
// under its old and its new name keeps the new one, wherever it stands,
// also inside a list, so the result never names a member twice.
func TestRenameKeepsTheNewNameWhenBothAreThere(t *testing.T) {
	changes := map[string]Change{"intervalHours": {Name: "interval_hours"}}
	for _, c := range []struct{ in, want string }{
		{`{"interval_hours":12,"intervalHours":6}`, `{"interval_hours":12}`},
		{`{"intervalHours":6,"mode":"local","interval_hours":12}`, `{"mode":"local","interval_hours":12}`},
		{`[{"intervalHours":6,"interval_hours":12},{"intervalHours":3}]`, `[{"interval_hours":12},{"interval_hours":3}]`},
	} {
		got, changed, err := Rename(c.in, changes)
		if err != nil || !changed || got != c.want {
			t.Errorf("Rename(%s) = %s, %v, %v; want %s", c.in, got, changed, err, c.want)
		}
	}
}
