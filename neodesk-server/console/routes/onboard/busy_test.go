package onboard_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/internal/sqliteuri"
)

// Quick support while another connection holds the SQLite file past
// every wait (a commit stuck on a slow disk): the answer says the server
// is busy and to try again instead of "Something went wrong on the
// server", and the next try once the file is free makes the session
// (#1123).
func TestQuickSupportSaysTheServerIsBusy(t *testing.T) {
	sdb := storetest.Migrated(t)
	if sdb.IsPostgres() {
		t.Skip("the file lock is SQLite's")
	}
	w := newWorld(t, sdb)
	operator := w.browser("operator")

	other, err := sql.Open("sqlite", sqliteuri.File(storetest.DSN(t, sdb), "_pragma=busy_timeout(5000)"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	ctx := context.Background()
	hold, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	res := operator.do(http.MethodPost, "/api/support/sessions", `{"name":"Ana"}`)
	if _, err := hold.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	_ = hold.Close()
	if res.status != http.StatusServiceUnavailable {
		t.Fatalf("quick support under a held file: %d %s; want 503", res.status, res.body)
	}
	got := res.json(t)
	if got["code"] != "database_busy" || got["error"] != "The server is busy saving other changes. Try again in a moment." {
		t.Fatalf("answer %v; want database_busy with its sentence", got)
	}

	if again := operator.do(http.MethodPost, "/api/support/sessions", `{"name":"Ana"}`); again.status != http.StatusCreated {
		t.Fatalf("quick support once the file is free: %d %s", again.status, again.body)
	}
}
