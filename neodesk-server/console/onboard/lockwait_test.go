package onboard_test

import (
	"context"
	"database/sql"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/api"
	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/onboard"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/internal/sqliteuri"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
)

// A code is made while another connection holds the SQLite file longer
// than the API server's statements wait for it: the console waits for the
// API server's answer and makes the code once the file is free, and
// leaves no second code behind. Quick support failed here with "timeout
// of 5000ms exceeded" or store_failed after a commit that took seconds on
// a slow disk (#1123).
func TestACodeIsMadeWhileTheFileIsHeldPastTheAPIServersWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "server.sqlite3")
	sdb, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sdb.Close() })
	apiSrv := api.New(config.DefaultConfig(), storetest.GoServer(t, sdb), peer.NewMap(), nil, "test")
	codes := onboard.NewCodes(goapi.New(apiSrv.InternalHandler()))

	other, err := sql.Open("sqlite", sqliteuri.File(path, "_pragma=busy_timeout(5000)"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	hold, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	const held = 6500 * time.Millisecond
	released := make(chan error, 1)
	go func() {
		time.Sleep(held)
		_, err := hold.ExecContext(context.Background(), `ROLLBACK`)
		_ = hold.Close()
		released <- err
	}()

	start := time.Now()
	code, record, err := codes.Create(ctx, onboard.NewCode{Kind: onboard.KindSupport, Name: "Quick support", TTLSeconds: 3600, MaxUses: 1})
	took := time.Since(start)
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if err != nil || code == "" {
		t.Fatalf("Create under a lock held %s: %q, %v after %s; want a code once the file is free", held, code, err, took.Round(time.Millisecond))
	}
	open, err := codes.List(ctx, onboard.KindSupport)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 || open[0].ID != record.ID {
		t.Fatalf("open support codes %+v, want only %s", open, record.ID)
	}
}

// A code call waits for an API server that answers later than the client's
// default five seconds: one lock wait of its own after another write's
// still ends in an answer, not in "timeout of 5000ms exceeded" (#1123).
func TestACodeCallWaitsForASlowAnswer(t *testing.T) {
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(goapi.DefaultTimeout + 700*time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":true,"code":"ABCD2345","record":{"id":"c1","kind":"support"}}`))
	})
	code, record, err := onboard.NewCodes(goapi.New(slow)).Create(context.Background(), onboard.NewCode{Kind: onboard.KindSupport, TTLSeconds: 3600, MaxUses: 1})
	if err != nil || code != "ABCD2345" || record.ID != "c1" {
		t.Fatalf("Create against a slow answer: %q %+v %v; want the code", code, record, err)
	}
}
