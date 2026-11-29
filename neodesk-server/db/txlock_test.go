package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// A transaction of the server that reads and then writes still writes when
// another connection to the file (the console's) committed in between:
// its transactions take the write lock when they begin, and wait for it
// (busy_timeout), instead of failing with SQLITE_BUSY at the first write.
func TestServerTransactionsSurviveAnotherWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.sqlite3")
	d, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	if _, err := d.db.ExecContext(ctx, `CREATE TABLE t (v INTEGER)`); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM t`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	// the other writer waits for the transaction instead of slipping in
	done := make(chan error, 1)
	go func() {
		_, err := other.ExecContext(ctx, `INSERT INTO t (v) VALUES (2)`)
		done <- err
	}()
	// time for the other writer to commit, if nothing holds it back
	time.Sleep(300 * time.Millisecond)
	if _, err := tx.ExecContext(ctx, `INSERT INTO t (v) VALUES (1)`); err != nil {
		t.Fatalf("the server's write after its read: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the other writer: %v", err)
	}
}
