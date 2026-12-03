package sqliteuri

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// A path with the characters a URI reads as syntax opens the file at
// that path: nothing is made at the part before them, and a second
// directory whose name differs only after them gets its own database.
func TestFileOpensThePathAsWritten(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"plain", "a#01", "a#02", "b?x=1", "c%20d", "e%"} {
		path := filepath.Join(root, dir, "db.sqlite3")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", File(path, "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"))
		if err != nil {
			t.Fatalf("%s: open: %v", dir, err)
		}
		if _, err := db.Exec(`CREATE TABLE t (x INTEGER)`); err != nil {
			t.Errorf("%s: create: %v (another directory's database?)", dir, err)
		}
		var mode string
		if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
			t.Errorf("%s: journal mode %q %v, want wal from the query", dir, mode, err)
		}
		_ = db.Close()
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: no database at the path: %v", dir, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			t.Errorf("file %q made beside the directories", e.Name())
		}
	}
}

func TestFileWithoutQuery(t *testing.T) {
	if got, want := File("/data/x#1/db", ""), "file:/data/x%231/db"; got != want {
		t.Errorf("File = %q, want %q", got, want)
	}
}
