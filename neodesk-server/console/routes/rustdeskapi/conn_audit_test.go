package rustdeskapi_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The NeoDesk and stock RustDesk clients post a connection record with id,
// uuid, type and peer [id, name] (src/server/connection.rs post_conn_audit),
// not host_id: the three records of one session are stored under the
// device's ID, the authorized one with the peer and the connection type.
func TestConnectionAuditTakesTheClientsFields(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		db = storetest.Prepare(t, db, storetest.GoServerFirst)
		w := routetest.New(t, routetest.Options{DB: db, Env: map[string]string{"RATE_LIMIT_MAX": "1000"}})
		machine := "4c4c4544-0042-3510-8048-b4c04f4d4c32"
		mustExec(t, db, `INSERT INTO peers (id, uuid, hostname) VALUES ('900300011', ?, 'desk')`, hex.EncodeToString([]byte(machine)))
		uuid := base64.StdEncoding.EncodeToString([]byte(machine))
		agent := w.SignedOut()
		for _, body := range []string{
			`{"ip":"198.51.100.7","action":"new","id":"900300011","uuid":"` + uuid + `","conn_id":7,"session_id":12345,"nonce":"n1"}`,
			`{"peer":["900200002","Front desk"],"type":1,"id":"900300011","uuid":"` + uuid + `","conn_id":7,"session_id":12345,"nonce":"n2"}`,
			`{"action":"close","id":"900300011","uuid":"` + uuid + `","conn_id":7,"session_id":12345,"nonce":"n3"}`,
		} {
			if got := agent.Do("POST", "/api/audit/conn", body); got.Status != 200 || got.Body != "{}" {
				t.Fatalf("POST /api/audit/conn %s: %d %s", body, got.Status, got.Body)
			}
		}
		ctx := context.Background()
		var n int
		if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM audit_connections WHERE host_id = '900300011'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 3 {
			t.Fatalf("%d records of 900300011, want 3", n)
		}
		var peerName, action string
		var connType int
		if err := db.QueryRow(ctx, `SELECT peer_name, action, conn_type FROM audit_connections WHERE host_id = '900300011' AND peer_id = '900200002'`).Scan(&peerName, &action, &connType); err != nil {
			t.Fatalf("the authorized record: %v", err)
		}
		if peerName != "Front desk" || action != "connect" || connType != 1 {
			t.Errorf("authorized record: peer_name %q, action %q, conn_type %d", peerName, action, connType)
		}

		// A record without host_id or id is still refused
		if got := agent.Do("POST", "/api/audit/conn", `{"uuid":"`+uuid+`","type":1}`); got.Status != 400 || got.Body != `{"error":"host_id is required"}` {
			t.Errorf("record without an id: %d %s", got.Status, got.Body)
		}
	})
}
