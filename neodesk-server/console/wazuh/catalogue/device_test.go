package catalogue_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// Every event of the app's device audit file has a row of its category,
// whose sample is the app's own line; every device row is an event of
// the app's file.
func TestDeviceRowsFollowTheApp(t *testing.T) {
	file := catalogue.DeviceEvents()
	if len(file.Events) < 14 {
		t.Fatalf("device-events.json has only %d events", len(file.Events))
	}
	inFile := map[string]bool{}
	for _, e := range file.Events {
		inFile[e.Type] = true
		r, ok := catalogue.Lookup(catalogue.Event, e.Type)
		switch {
		case !ok:
			t.Errorf("the app writes %s, which has no row in deviceRows (device.go); add one with offset %d",
				e.Type, nextFree(t, catalogue.EventBlock()))
			continue
		case !r.Device:
			t.Errorf("%s is a row of the server's events, not of the device audit file", e.Type)
		case string(r.Category) != e.Category:
			t.Errorf("%s: row category %s, the app writes %s", e.Type, r.Category, e.Category)
		}
		if !sameLine(t, catalogue.Sample(r), []byte(e.Sample)) {
			t.Errorf("%s: the row's sample is not the app's line", e.Type)
		}
		if err := catalogue.Check([]byte(e.Sample)); err != nil {
			t.Errorf("%s: the app's sample breaks the field table: %v", e.Type, err)
		}
	}
	for _, r := range catalogue.Rows() {
		if r.Device && !inFile[r.Key] {
			t.Errorf("device row %s: the app's device-events.json has no such event; delete the row, its offset %d stays in the ledger",
				r.Key, r.Offset)
		}
	}
}

// sameLine reports whether two event lines hold the same fields and
// values but for the event's id.
func sameLine(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y map[string]any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	for _, m := range []map[string]any{x, y} {
		delete(m["neodesk"].(map[string]any)["event"].(map[string]any), "id")
	}
	return reflect.DeepEqual(x, y)
}

// Every field the app may write is in the field table with the same
// type, and takes no value the table refuses.
func TestDeviceFieldsAreInTheTable(t *testing.T) {
	file := catalogue.DeviceEvents()
	if file.Schema != 1 {
		t.Fatalf("device-events.json is of schema %d, the field table of schema 1", file.Schema)
	}
	table := map[string]catalogue.Field{}
	for _, f := range catalogue.Fields() {
		table[f.Path] = f
	}
	described := map[string]bool{}
	for _, f := range file.Fields {
		described[f.Path] = true
		mine, ok := table[f.Path]
		if !ok {
			t.Errorf("the app writes %s, which the field table (fields.go) lacks", f.Path)
			continue
		}
		if string(mine.Type) != f.Type {
			t.Errorf("%s: the app writes a %s, the field table has a %s", f.Path, f.Type, mine.Type)
		}
		if len(mine.Values) == 0 {
			continue
		}
		for _, v := range f.Values {
			if !slices.Contains(mine.Values, v) {
				t.Errorf("%s: the app writes %q, which the field table doesn't allow", f.Path, v)
			}
		}
	}
	for _, e := range file.Events {
		for _, p := range e.Fields {
			if !described[p] {
				t.Errorf("%s names the field %s, which device-events.json doesn't describe", e.Type, p)
			}
		}
	}
}

// Every device row has a vector, so the content job sends every line the
// app writes through Wazuh.
func TestEveryDeviceRowHasAVector(t *testing.T) {
	vectors := map[string]bool{}
	for _, v := range catalogue.Vectors() {
		if v.Kind == catalogue.Event {
			vectors[v.Key] = true
		}
	}
	n := 0
	for _, r := range catalogue.Rows() {
		if !r.Device {
			continue
		}
		n++
		if !vectors[r.Key] {
			t.Errorf("device row %s has no vector: it needs a rule (a parent in the tree)", r.Key)
		}
	}
	if n == 0 {
		t.Fatal("no device rows")
	}
}
