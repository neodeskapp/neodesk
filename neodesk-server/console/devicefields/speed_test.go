package devicefields_test

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// TestListSpeed times what the device list does with fields on a server
// with 10,000 devices and 20 fields, each device with a value of every
// field: the values of every device (ListValues), a filter of three
// conditions (Match), a search through the text values (Search) and a
// sort by a field (SortByValue). It runs only with NEODESK_FIELDS_SPEED=1
// and logs the median of seven runs of each; on PostgreSQL it needs
// NEODESK_TEST_POSTGRES_DSN, and NEODESK_FIELDS_SPEED_DB=sqlite runs it on
// SQLite.
//
//	NEODESK_FIELDS_SPEED=1 go test ./console/devicefields/ -run TestListSpeed -v
func TestListSpeed(t *testing.T) {
	if os.Getenv("NEODESK_FIELDS_SPEED") != "1" {
		t.Skip("NEODESK_FIELDS_SPEED is not 1")
	}
	var db *store.DB
	if os.Getenv("NEODESK_FIELDS_SPEED_DB") == "sqlite" {
		db = storetest.SQLite(t)
	} else {
		db = storetest.Postgres(t)
	}
	db = storetest.Prepare(t, db, storetest.GoServerFirst)
	s := devicefields.New(db)
	ctx := context.Background()
	const devices, perType = 10000, 3

	// 20 fields: three of each type but choice (two), and one of each kind
	// restricted or of an organization
	types := []string{"text", "longtext", "number", "date", "yesno", "link", "choice"}
	var fields []*devicefields.Field
	for _, typ := range types {
		n := perType
		if typ == "choice" {
			n = 2
		}
		for i := 0; i < n; i++ {
			in := devicefields.Input{Key: ptr(fmt.Sprintf("%s_%d", typ, i)), Label: ptr(fmt.Sprintf("%s %d", typ, i)), Type: ptr(typ)}
			if typ == "choice" {
				in.Choices = &[]devicefields.ChoiceInput{{Label: "Gold"}, {Label: "Silver"}, {Label: "Bronze"}, {Label: "None"}}
			}
			if i == 1 && typ == "text" {
				in.Restricted = ptr(true)
			}
			if i == 2 && typ == "number" {
				in.OrgID = ptr("acme")
			}
			fields = append(fields, create(t, s, in))
		}
	}
	if len(fields) != 20 {
		t.Fatalf("%d fields", len(fields))
	}

	ids := make([]string, devices)
	for i := range ids {
		ids[i] = fmt.Sprintf("%09d", 100000000+i)
	}
	value := func(f *devicefields.Field, i int) any {
		switch f.Type {
		case "text":
			return fmt.Sprintf("Customer %d", i%250)
		case "longtext":
			return fmt.Sprintf("Rack %d, row %d\nnotes for device %d", i%40, i%12, i)
		case "number":
			return float64(i % 1000)
		case "date":
			return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i%730).Format("2006-01-02")
		case "yesno":
			return i%3 == 0
		case "link":
			return fmt.Sprintf("https://wiki.example.com/devices/%d", i)
		}
		return []string{"Gold", "Silver", "Bronze", "None"}[i%4]
	}

	// Seed in batches of 1,000 rows
	seedStart := time.Now()
	type row struct {
		field  int64
		device string
		p      devicefields.Parsed
	}
	var batch []row
	flush := func() {
		if len(batch) == 0 {
			return
		}
		var sb strings.Builder
		args := make([]any, 0, len(batch)*5)
		sb.WriteString(`INSERT INTO device_field_values (field_id, device_id, value, value_num, updated_ms) VALUES `)
		for i, r := range batch {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString("(?, ?, ?, ?, ?)")
			var num any
			if r.p.Num != nil {
				num = *r.p.Num
			}
			args = append(args, r.field, r.device, r.p.Stored, num, int64(1))
		}
		if _, err := db.Exec(ctx, sb.String(), args...); err != nil {
			t.Fatal(err)
		}
		batch = batch[:0]
	}
	for i, id := range ids {
		for _, f := range fields {
			p, err := f.Parse(value(f, i))
			if err != nil {
				t.Fatalf("%s: %v", f.Key, err)
			}
			batch = append(batch, row{f.ID, id, p})
			if len(batch) == 1000 {
				flush()
			}
		}
	}
	flush()
	// Half the devices are in Acme
	if _, err := db.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ('acme', 'Acme', 'acme')`); err != nil {
		t.Fatal(err)
	}
	for start := 0; start < devices/2; start += 1000 {
		var sb strings.Builder
		var args []any
		sb.WriteString(`INSERT INTO org_devices (org_id, device_id) VALUES `)
		for i := start; i < start+1000 && i < devices/2; i++ {
			if i > start {
				sb.WriteString(", ")
			}
			sb.WriteString("('acme', ?)")
			args = append(args, ids[i*2])
		}
		if _, err := db.Exec(ctx, sb.String(), args...); err != nil {
			t.Fatal(err)
		}
	}
	if db.Dialect() == store.Postgres {
		if _, err := db.Exec(ctx, `ANALYZE device_field_values`); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s: seeded %d values in %v", db.Dialect(), devices*len(fields), time.Since(seedStart).Round(time.Millisecond))

	v := &devicefields.Viewer{AllOrgs: true, Restricted: true}
	conds, err := devicefields.ParseConditions([]string{"number_0:min:500", "date_1:max:2026-12-31", "choice_0:eq:Gold"})
	if err != nil {
		t.Fatal(err)
	}
	median := func(name string, fn func() int) {
		var times []time.Duration
		n := 0
		for i := 0; i < 7; i++ {
			start := time.Now()
			n = fn()
			times = append(times, time.Since(start))
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		t.Logf("%s: %-34s median %7.1f ms (min %.1f, max %.1f), %d devices", db.Dialect(), name,
			ms(times[3]), ms(times[0]), ms(times[6]), n)
	}
	var values map[string]map[string]any
	median("ListValues (10,000 devices)", func() int {
		var err error
		if values, _, err = s.ListValues(ctx, v, ids); err != nil {
			t.Fatal(err)
		}
		return len(values)
	})
	var kept []string
	median("Match, 3 conditions", func() int {
		var err error
		if kept, err = s.Match(ctx, v, conds, ids); err != nil {
			t.Fatal(err)
		}
		return len(kept)
	})
	median("Search \"customer 17\"", func() int {
		found, err := s.Search(ctx, v, "customer 17")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, id := range ids {
			if found(id) {
				n++
			}
		}
		return n
	})
	textField := devicefields.ByKey(fields, "text_0")
	median("SortByValue text (10,000)", func() int {
		order := append([]string(nil), ids...)
		textField.SortByValue(order, values, false)
		return len(order)
	})
	numberField := devicefields.ByKey(fields, "number_0")
	median("SortByValue number (10,000)", func() int {
		order := append([]string(nil), ids...)
		numberField.SortByValue(order, values, true)
		return len(order)
	})
	median("list: Match+ListValues+sort", func() int {
		kept, err := s.Match(ctx, v, conds, ids)
		if err != nil {
			t.Fatal(err)
		}
		vals, _, err := s.ListValues(ctx, v, kept)
		if err != nil {
			t.Fatal(err)
		}
		numberField.SortByValue(kept, vals, false)
		return len(kept)
	})
	median("list: Search+ListValues (all)", func() int {
		found, err := s.Search(ctx, v, "rack 7")
		if err != nil {
			t.Fatal(err)
		}
		vals, _, err := s.ListValues(ctx, v, ids)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, id := range ids {
			if found(id) && vals[id] != nil {
				n++
			}
		}
		return n
	})
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
