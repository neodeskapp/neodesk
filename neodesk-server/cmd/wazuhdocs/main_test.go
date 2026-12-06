package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTablesAreCheckedIn(t *testing.T) {
	tables, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(checkedIn)
	if err != nil || len(entries) != len(tables) {
		t.Errorf("want %d checked-in tables, found %d (%v); run go generate ./cmd/wazuhdocs", len(tables), len(entries), err)
	}
	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			got, err := os.ReadFile(filepath.Join(checkedIn, table.name))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != table.markdown {
				t.Error("table has changed; run go generate ./cmd/wazuhdocs")
			}
		})
	}
}
