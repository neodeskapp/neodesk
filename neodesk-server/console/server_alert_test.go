package console

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// A correlation alert of many failed sign-ins from one address bans it
// only while the rule is switched on, and never an address of a
// signed-in administrator's session; one of many devices deleted by an
// API token proposes to revoke the token and revokes nothing.
func TestServerAlertBansAndProposes(t *testing.T) {
	sdb := storetest.Migrated(t)
	storetest.GoServer(t, sdb)
	w := newWorld(t, setup{db: sdb})
	ctx := context.Background()
	var admin, viewer int64
	for name, role := range map[string]string{"ban-admin": "admin", "ban-viewer": "viewer"} {
		if _, err := sdb.Exec(ctx, `INSERT INTO users (username, password_hash, role) VALUES (?, 'x', ?)`, name, role); err != nil {
			t.Fatal(err)
		}
	}
	if err := sdb.QueryRow(ctx, `SELECT id FROM users WHERE username = 'ban-admin'`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	if err := sdb.QueryRow(ctx, `SELECT id FROM users WHERE username = 'ban-viewer'`).Scan(&viewer); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour).UnixMilli()
	for i, s := range []struct {
		user int64
		ip   string
	}{{admin, "198.51.100.20"}, {viewer, "198.51.100.21"}} {
		if _, err := sdb.Exec(ctx, `INSERT INTO panel_sessions (sid, session_json, expires_at, user_id, ip_address, is_active) VALUES (?, '{}', `+
			sdb.Pick("?", "to_timestamp(? / 1000.0)")+`, ?, ?, `+sdb.Pick("1", "TRUE")+`)`, "sid-ban-"+string(rune('a'+i)), future, s.user, s.ip); err != nil {
			t.Fatal(err)
		}
	}
	var bans []AddressBanRequest
	w.s.SetAddressBanner(func(b AddressBanRequest) AddressBanResult {
		bans = append(bans, b)
		return AddressBanResult{Outcome: "issued"}
	})
	data, _ := json.Marshal(map[string]any{"neodesk": map[string]any{"actor": map[string]any{"kind": "account", "ip": "198.51.100.9"}}})
	brute := wazuh.ServerAlert{RuleID: "117900", Description: "Many failed sign-ins from one address", Data: data}
	w.s.ServerAlert(ctx, brute)
	if len(bans) != 0 {
		t.Fatalf("banned while the rule is off: %+v", bans)
	}
	if err := alerts.WriteResponseFence(ctx, sdb, alerts.ResponseFence{BanFailedSignins: true, BanMinutes: 45}); err != nil {
		t.Fatal(err)
	}
	w.s.ServerAlert(ctx, brute)
	if len(bans) != 1 || bans[0].IP != "198.51.100.9" || bans[0].Minutes != 45 {
		t.Fatalf("bans %+v", bans)
	}
	if !slices.Contains(bans[0].Protected, "198.51.100.20") || slices.Contains(bans[0].Protected, "198.51.100.21") {
		t.Fatalf("protected %v: want the admin's session address and not the viewer's", bans[0].Protected)
	}

	tokenData, _ := json.Marshal(map[string]any{"neodesk": map[string]any{"actor": map[string]any{"kind": "api_token", "id": "tok_1", "name": "ci"}}})
	w.s.ServerAlert(ctx, wazuh.ServerAlert{RuleID: "117902", Description: "Many devices deleted", Data: tokenData})
	var n int
	if err := sdb.QueryRow(ctx, `SELECT COUNT(*) FROM device_response_auto WHERE kind = 'token_revoke' AND outcome = 'proposed' AND action_id = 'token:tok_1'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("proposals %d (%v)", n, err)
	}
	// An account's mass delete proposes nothing
	acct, _ := json.Marshal(map[string]any{"neodesk": map[string]any{"actor": map[string]any{"kind": "account", "id": "7"}}})
	w.s.ServerAlert(ctx, wazuh.ServerAlert{RuleID: "117902", Data: acct})
	if err := sdb.QueryRow(ctx, `SELECT COUNT(*) FROM device_response_auto WHERE kind = 'token_revoke'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("proposals after an account's delete: %d", n)
	}
}
