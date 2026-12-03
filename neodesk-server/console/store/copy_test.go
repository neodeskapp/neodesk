package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A copy of the SQLite database (the backups' VACUUM INTO) runs beside
// the console's writes: it finishes while a write holds the one write
// connection, and leaves it to that write (#635). On the write connection
// it waited for the write, and the writes behind it for the copy.
func TestCopySQLiteRunsBesideAWrite(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "db.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ctx, `CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO notes (text) VALUES ('kept')`); err != nil {
		t.Fatal(err)
	}

	writing, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- db.InTx(ctx, func(tx *Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO notes (text) VALUES ('later')`); err != nil {
				return err
			}
			close(writing)
			<-release
			return nil
		})
	}()
	<-writing
	path := filepath.Join(t.TempDir(), "copy.sqlite3")
	copyCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err = db.CopySQLiteTo(copyCtx, path)
	cancel()
	close(release)
	if werr := <-done; werr != nil {
		t.Fatalf("the write: %v", werr)
	}
	if err != nil {
		t.Fatalf("the copy while a write runs: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("the copy: %v %v", info, err)
	}
	copied, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	var n int
	if err := copied.QueryRow(ctx, `SELECT COUNT(*) FROM notes`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the copy holds %d notes (%v), want the one committed before it", n, err)
	}
}
