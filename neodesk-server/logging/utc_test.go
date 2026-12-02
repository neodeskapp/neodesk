package logging

import (
	"bytes"
	"encoding/json"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Log lines carry their time in UTC as RFC 3339 with milliseconds, in
// text and in JSON mode, whatever the zone of the process.
func TestLogTimesAreUTCRFC3339(t *testing.T) {
	defer Setup("text", "info")
	stamp := `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z`

	var text bytes.Buffer
	setupTo(&text, "text", "info")
	before := time.Now().Add(-time.Second)
	log.Printf("[api] listening")
	line := text.String()
	m := regexp.MustCompile(`^(` + stamp + `) \[api\] listening\n$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("text line %q does not start with a UTC RFC 3339 time", line)
	}
	if at, err := time.Parse(time.RFC3339Nano, m[1]); err != nil || at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Errorf("text line time %s (%v) is not now", m[1], err)
	}

	var js bytes.Buffer
	setupTo(&js, "json", "info")
	log.Printf("[api] listening")
	var entry jsonEntry
	if err := json.Unmarshal(js.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^`+stamp+`$`).MatchString(entry.Timestamp) || entry.Message != "listening" {
		t.Errorf("JSON entry %+v: want a UTC RFC 3339 time with milliseconds", entry)
	}

	// The level filter still reads the line without the time
	text.Reset()
	setupTo(&text, "text", "warn")
	log.Printf("[api] listening")
	log.Printf("WARN: disk low")
	if got := text.String(); strings.Contains(got, "listening") || !strings.HasSuffix(got, " WARN: disk low\n") {
		t.Errorf("warn level wrote %q", got)
	}
}
