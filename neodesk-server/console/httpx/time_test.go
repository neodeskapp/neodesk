package httpx

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestISOTimeOutsideFourDigitYears(t *testing.T) {
	cases := map[string]time.Time{
		"+010000-01-01T00:00:00.000Z": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		"-000001-12-31T23:59:59.999Z": time.Date(-1, 12, 31, 23, 59, 59, 999_999_999, time.UTC),
	}
	for want, at := range cases {
		if got := ISOTime(at); got != want {
			t.Errorf("ISOTime(%v) = %s, want %s", at, got, want)
		}
	}
}

// Every instant in an answer has one form, whatever zone and precision the
// time had, and an unset time is null.
func TestTimeJSON(t *testing.T) {
	berlin := time.FixedZone("CET", 3600)
	type answer struct {
		At    Time  `json:"at"`
		Unset Time  `json:"unset"`
		Ptr   *Time `json:"ptr"`
		Nil   *Time `json:"nil"`
	}
	got, err := json.Marshal(answer{
		At:    TimeOf(time.Date(2026, 12, 2, 15, 3, 5, 123_987_000, berlin)),
		Ptr:   TimePtr(&[]time.Time{time.Date(2026, 12, 2, 14, 3, 5, 0, time.UTC)}[0]),
		Unset: TimeOf(time.Time{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"at":"2026-12-02T14:03:05.123Z","unset":null,"ptr":"2026-12-02T14:03:05.000Z","nil":null}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got, _ := json.Marshal(UnixMilliTime(0)); string(got) != "null" {
		t.Errorf("UnixMilliTime(0) = %s, want null", got)
	}
	if got, _ := json.Marshal(UnixTime(1764684185)); string(got) != `"2025-12-02T14:03:05.000Z"` {
		t.Errorf("UnixTime = %s", got)
	}
}

// A request may give any offset; the time is kept in UTC. Text without a
// zone is refused with an error that names the form.
func TestTimeFromRequest(t *testing.T) {
	good := map[string]string{
		`"2026-12-02T14:03:05.123Z"`:    "2026-12-02T14:03:05.123Z",
		`"2026-12-02T15:03:05+01:00"`:   "2026-12-02T14:03:05.000Z",
		`"2026-12-02T09:03:05.5-05:00"`: "2026-12-02T14:03:05.500Z",
		`"2026-12-02T14:03:05.123456Z"`: "2026-12-02T14:03:05.123Z",
		`"2026-12-02t14:03:05z"`:        "2026-12-02T14:03:05.000Z",
		`null`:                          "",
	}
	for in, want := range good {
		var v Time
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if v.String() != want {
			t.Errorf("%s reads as %q, want %q", in, v.String(), want)
		}
		if !v.IsZero() && v.Location() != time.UTC {
			t.Errorf("%s is kept in %s, want UTC", in, v.Location())
		}
	}
	for _, in := range []string{`"2026-12-02 14:03:05"`, `"2026-12-02T14:03:05"`, `"2026-12-02"`, `""`, `1764684185000`, `"yesterday"`} {
		var v Time
		err := json.Unmarshal([]byte(in), &v)
		if !errors.Is(err, ErrTimeFormat) {
			t.Errorf("%s: error %v, want ErrTimeFormat", in, err)
		}
	}
	if !strings.Contains(ErrTimeFormat.Error(), "RFC 3339") {
		t.Errorf("the error does not name the form: %s", ErrTimeFormat)
	}
}

// A column reads the same on both databases: SQLite text with or without
// a zone and a driver time give one instant.
func TestTimeScan(t *testing.T) {
	want := "2026-12-02T14:03:05.000Z"
	for _, src := range []any{
		"2026-12-02 14:03:05",
		[]byte("2026-12-02 14:03:05"),
		"2026-12-02T14:03:05Z",
		"2026-12-02 15:03:05+01:00",
		"2026-12-02 15:03:05+01",
		time.Date(2026, 12, 2, 15, 3, 5, 0, time.FixedZone("CET", 3600)),
	} {
		var v Time
		if err := v.Scan(src); err != nil {
			t.Errorf("%v: %v", src, err)
			continue
		}
		if v.String() != want {
			t.Errorf("%v scans as %q, want %q", src, v.String(), want)
		}
	}
	for _, src := range []any{nil, ""} {
		var v Time
		if err := v.Scan(src); err != nil || !v.IsZero() {
			t.Errorf("%v scans as %v, %v; want zero", src, v, err)
		}
	}
	// Text that is no time reads as unset, not as an error that fails
	// the whole read
	var v Time
	if err := v.Scan("soon"); err != nil || !v.IsZero() {
		t.Errorf("text that is no time scans as %v, %v; want zero", v, err)
	}
}
