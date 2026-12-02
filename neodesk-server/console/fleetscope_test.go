package console

import (
	"context"
	"errors"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/api"
	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
)

// The device scope a fleet run of an account keeps to is the one the
// account has in the console: an operator given one of two devices
// reaches that one, an admin every device, and a name that is no account
// none (#382).
func TestFleetScopeOfAnAccount(t *testing.T) {
	db := storetest.Migrated(t)
	gdb := storetest.GoServer(t, db)
	apiSrv := api.New(config.DefaultConfig(), gdb, peer.NewMap(), nil, "test")
	w := newWorld(t, setup{db: db, api: apiSrv.InternalHandler()})
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO peers (id) VALUES ('111000111')`,
		`INSERT INTO peers (id) VALUES ('222000222')`,
		`INSERT INTO user_peer_grants (user_id, peer_id) VALUES (5, '111000111')`,
		// Restricted: an operator sees only what it was given
		`INSERT INTO settings (key, value) VALUES ('device_scope_default', 'restricted')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	allowed, err := w.s.FleetScope(ctx, "e2e_operator")
	if err != nil || allowed == nil {
		t.Fatalf("operator: %v, limited %v", err, allowed != nil)
	}
	if !allowed("111000111") || allowed("222000222") {
		t.Errorf("operator reaches 111000111 %v, 222000222 %v; want only the granted one", allowed("111000111"), allowed("222000222"))
	}
	if allowed, err := w.s.FleetScope(ctx, "e2e_admin"); err != nil || allowed != nil {
		t.Errorf("admin: %v, limited %v; want every device", err, allowed != nil)
	}
	for _, name := range []string{"nobody", ""} {
		if _, err := w.s.FleetScope(ctx, name); !errors.Is(err, api.ErrFleetAccountGone) {
			t.Errorf("%q: %v, want ErrFleetAccountGone", name, err)
		}
	}
}
