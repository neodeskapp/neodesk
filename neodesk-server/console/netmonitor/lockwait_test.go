package netmonitor

import (
	"context"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The prune after a check with no more than the checks a target keeps
// leaves the console's write connection alone, so a lock another
// connection holds on the SQLite file doesn't park it (#1123). Beyond the
// limit the oldest checks still go.
func TestPruneWithinTheLimitLeavesTheWriterAlone(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := context.Background()
	if _, err := db.Exec(ctx, "INSERT INTO network_targets (id, name, host, check_type) VALUES (1, 't', 'h', 'ping')"); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if err := InsertCheck(ctx, db, NewCheck{TargetID: Num(1), Status: Text("up"), RTT: Num(1), StatusCode: Null(), ErrorMsg: Null()}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		check()
	}

	release := storetest.HoldFile(t, db)
	storetest.AtOnce(t, "the prune within the limit", func() error { return PruneChecks(ctx, db, Num(1), 3) })
	release()

	check()
	if err := PruneChecks(ctx, db, Num(1), 3); err != nil {
		t.Fatal(err)
	}
	var n, first int
	if err := db.QueryRow(ctx, "SELECT COUNT(*), MIN(id) FROM network_checks WHERE target_id = 1").Scan(&n, &first); err != nil {
		t.Fatal(err)
	}
	if n != 3 || first != 2 {
		t.Fatalf("%d checks from id %d after the prune, want 3 from id 2", n, first)
	}
}
