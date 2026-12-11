package admintoken

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The token sweep runs at least once a minute. With no token due and
// nothing made by a deleted token, it leaves the console's write
// connection alone, so a lock another connection holds on the SQLite file
// doesn't park it (#1123). What a deleted token made still ends.
func TestSweepWithNothingToEndLeavesTheWriterAlone(t *testing.T) {
	db := storetest.Migrated(t)
	storetest.GoServerMigrate(t, db)
	ctx := context.Background()
	s := newService(t, db, nil)
	if _, _, err := s.Create(ctx, Creator{ID: 7, Username: "ann", Holds: holdsAll},
		Input{Name: "live", Permissions: []string{"device.view"}, ExpiresAt: time.Now().Add(time.Hour)}, known); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	release := storetest.HoldFile(t, db)
	storetest.AtOnce(t, "the token sweep", func() error {
		endings, err := s.Sweep(ctx)
		if err == nil && len(endings) != 0 {
			t.Errorf("endings with nothing to end: %+v", endings)
		}
		return err
	})
	release()

	setConfig(t, db, "gal_gone", `{"id":"g1","peer_ids":["P1"],"created_by":"ann","expires_at":"`+later+`","created_at":"`+later+`","view_only":false,"created_by_token":"zzzzzzzzzzzz"}`)
	endings, err := s.Sweep(ctx)
	if err != nil || len(endings) != 1 || endings[0].Why != EndDeleted {
		t.Fatalf("sweep with a deleted token's guest link: %+v, %v", endings, err)
	}
	if link := config(t, db, "gal_gone"); !strings.Contains(link, `"revoked_at":`) {
		t.Errorf("the deleted token's guest link is not revoked: %s", link)
	}
}
