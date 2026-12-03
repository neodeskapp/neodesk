// Package ownershipinventory checks the migration inventory against the server's registrations.
package ownershipinventory

import (
	"encoding/csv"
	"io"
	"slices"
	"strings"
	"testing"

	_ "embed"
)

//go:embed surfaces.tsv
var surfaces string

//go:embed profiles.tsv
var profiles string

// Check compares the registered names of a surface with its reviewed entries.
func Check(t *testing.T, surface string, registered []string) {
	t.Helper()
	knownProfiles := make(map[string]bool)
	for _, columns := range read(t, profiles, 5) {
		profile := columns[0]
		if knownProfiles[profile] {
			t.Fatalf("duplicate ownership profile %q", profile)
		}
		knownProfiles[profile] = true
	}

	entries := make(map[string]bool)
	for _, columns := range read(t, surfaces, 4) {
		kind, id, owner, profile := columns[0], columns[1], columns[2], columns[3]
		if !knownProfiles[profile] {
			t.Fatalf("%s %q (%s) uses unknown ownership profile %q", kind, id, owner, profile)
		}
		if kind != surface {
			continue
		}
		if entries[id] {
			t.Fatalf("%s %q has more than one inventory entry", surface, id)
		}
		entries[id] = true
	}
	if len(entries) == 0 || len(registered) == 0 {
		t.Fatalf("%s has %d inventory entries and %d registrations", surface, len(entries), len(registered))
	}

	unclassified := make(map[string]bool)
	for _, id := range registered {
		if _, exists := entries[id]; !exists {
			unclassified[id] = true
		} else {
			entries[id] = false
		}
	}
	var missing, stale []string
	for id := range unclassified {
		missing = append(missing, id)
	}
	for id, unseen := range entries {
		if unseen {
			stale = append(stale, id)
		}
	}
	slices.Sort(missing)
	slices.Sort(stale)
	if len(missing) > 0 {
		t.Errorf("%s registrations missing from the ownership inventory:\n%s", surface, strings.Join(missing, "\n"))
	}
	if len(stale) > 0 {
		t.Errorf("%s entries with no registration:\n%s", surface, strings.Join(stale, "\n"))
	}
}

func read(t *testing.T, contents string, fields int) [][]string {
	t.Helper()
	reader := csv.NewReader(strings.NewReader(contents))
	reader.Comma = '\t'
	reader.Comment = '#'
	reader.FieldsPerRecord = fields
	var rows [][]string
	for {
		row, err := reader.Read()
		if err == io.EOF {
			return rows
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, col := range row {
			if strings.TrimSpace(col) == "" {
				t.Fatalf("blank ownership inventory field in %q", row)
			}
		}
		rows = append(rows, row)
	}
}
