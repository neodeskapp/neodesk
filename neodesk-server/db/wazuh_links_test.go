package db

import (
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

// wazuhExec runs a statement on the database under test, written with
// $1 placeholders.
func wazuhExec(t *testing.T, database Database, q string, args ...any) {
	t.Helper()
	var err error
	switch d := database.(type) {
	case *SQLiteDB:
		_, err = d.db.Exec(sqlitePlaceholders(q), args...)
	case *PostgresDB:
		_, err = d.pool.Exec(d.ctx, q, args...)
	}
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func wazuhRow(t *testing.T, database Database, q string, args ...any) string {
	t.Helper()
	var out string
	var err error
	switch d := database.(type) {
	case *SQLiteDB:
		err = d.db.QueryRow(sqlitePlaceholders(q), args...).Scan(&out)
	case *PostgresDB:
		err = d.pool.QueryRow(d.ctx, q, args...).Scan(&out)
	}
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return out
}

// A link of a Wazuh agent belongs to the device row: deleting the device
// ends it and takes the proofs and suggestions naming it, so a new device
// with the same id inherits nothing; a changed id keeps the link and its
// proofs; a device that changes organization loses its links. All of it
// happens in the transaction that changes the device. A database without
// the console's Wazuh tables is left alone.
func TestDeviceLifecycleActsOnWazuhLinks(t *testing.T) {
	panelGroupStores(t, func(t *testing.T, database Database) {
		suffix := strings.NewReplacer("/", "", "_", "").Replace(t.Name())
		if len(suffix) > 20 {
			suffix = suffix[len(suffix)-20:]
		}
		dev := func(n string) string { return "wz" + n + suffix }
		// Without the tables nothing fails
		if err := database.UpsertPeer(&Peer{ID: dev("0"), UUID: "u0" + suffix}); err != nil {
			t.Fatal(err)
		}
		if err := database.DeletePeer(dev("0")); err != nil {
			t.Fatalf("delete without the Wazuh tables: %v", err)
		}
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_connections (id TEXT PRIMARY KEY, org_id TEXT)`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_agents (connection_id TEXT NOT NULL, agent_id TEXT NOT NULL, org_id TEXT,
			device_id TEXT NOT NULL DEFAULT '', link_kind TEXT NOT NULL DEFAULT '', linked_ms BIGINT NOT NULL DEFAULT 0,
			linked_by TEXT NOT NULL DEFAULT '', registered_device_id TEXT NOT NULL DEFAULT '', reported_device_id TEXT NOT NULL DEFAULT '',
			label_device_id TEXT NOT NULL DEFAULT '', rev BIGINT NOT NULL DEFAULT 1, first_seen_ms BIGINT NOT NULL DEFAULT 0,
			last_seen_ms BIGINT NOT NULL DEFAULT 0, PRIMARY KEY (connection_id, agent_id))`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_link_suggestions (connection_id TEXT NOT NULL, agent_id TEXT NOT NULL,
			device_id TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', PRIMARY KEY (connection_id, agent_id, device_id))`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_device_state (
			connection_id TEXT NOT NULL, agent_id TEXT NOT NULL, kind TEXT NOT NULL, device_id TEXT NOT NULL,
			PRIMARY KEY (connection_id, agent_id, kind))`)
		// The console's own tables may be there already (a shared test
		// database): rows of this run only, removed afterwards. The
		// connection has no row: its organization reads as NULL
		conn := "wzc" + suffix
		t.Cleanup(func() {
			wazuhExec(t, database, `DELETE FROM wazuh_agents WHERE connection_id = $1`, conn)
			wazuhExec(t, database, `DELETE FROM wazuh_device_state WHERE connection_id = $1`, conn)
			wazuhExec(t, database, `DELETE FROM wazuh_link_suggestions WHERE connection_id = $1`, conn)
		})
		org := &Organization{ID: "o" + suffix, Name: "Org " + suffix, Slug: "o" + strings.ToLower(suffix), Settings: "{}",
			CreatedAt: httpx.TimeOf(time.Now().UTC())}
		if err := database.CreateOrganization(org); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = database.DeleteOrganization(org.ID)
			for _, n := range []string{"0", "1", "2", "3", "9"} {
				_ = database.HardDeletePeer(dev(n))
			}
		})
		for _, n := range []string{"1", "2", "3"} {
			if err := database.UpsertPeer(&Peer{ID: dev(n), UUID: "u" + n + suffix}); err != nil {
				t.Fatal(err)
			}
			wazuhExec(t, database, `INSERT INTO wazuh_agents (connection_id, agent_id, org_id, device_id, link_kind, registered_device_id,
				first_seen_ms, last_seen_ms) VALUES ($1, $2, 'acme', $3, 'registered', $3, 1, 1)`, conn, "00"+n, dev(n))
			for _, kind := range []string{"vulnerabilities", "sca", "inventory"} {
				wazuhExec(t, database, `INSERT INTO wazuh_device_state (connection_id, agent_id, kind, device_id) VALUES ($1, $2, $3, $4)`,
					conn, "00"+n, kind, dev(n))
			}
			wazuhExec(t, database, `INSERT INTO wazuh_link_suggestions (connection_id, agent_id, device_id) VALUES ($1, $2, $3)`, conn, "10"+n, dev(n))
		}
		// Rows that only name a device in a proof: their revision moves
		// too when the device goes or changes its id
		wazuhExec(t, database, `INSERT INTO wazuh_agents (connection_id, agent_id, reported_device_id, first_seen_ms, last_seen_ms)
			VALUES ($1, '004', $2, 1, 1)`, conn, dev("1"))
		wazuhExec(t, database, `INSERT INTO wazuh_agents (connection_id, agent_id, label_device_id, first_seen_ms, last_seen_ms)
			VALUES ($1, '005', $2, 1, 1)`, conn, dev("2"))
		rev := func(agent string) string {
			return wazuhRow(t, database, `SELECT CAST(rev AS TEXT) FROM wazuh_agents WHERE connection_id = $1 AND agent_id = $2`, conn, agent)
		}
		link := func(agent string) string {
			return wazuhRow(t, database, `SELECT device_id || '|' || link_kind || '|' || registered_device_id || '|' || COALESCE(org_id, '')
				FROM wazuh_agents WHERE connection_id = $1 AND agent_id = $2`, conn, agent)
		}
		count := func(q string, args ...any) string { return wazuhRow(t, database, q, args...) }
		countState := func(d string) string {
			return count(`SELECT CAST(COUNT(*) AS TEXT) FROM wazuh_device_state WHERE device_id = $1 AND connection_id = $2`, d, conn)
		}

		// Deleted: the link ends, the proof and the suggestion go
		if err := database.DeletePeer(dev("1")); err != nil {
			t.Fatal(err)
		}
		if got := link("001"); got != "|||" {
			t.Errorf("after delete: %q", got)
		}
		for _, a := range []string{"001", "004"} {
			if rev(a) == "1" {
				t.Errorf("agent %s: the delete left its revision", a)
			}
		}
		if got := count(`SELECT CAST(COUNT(*) AS TEXT) FROM wazuh_link_suggestions WHERE device_id = $1`, dev("1")); got != "0" {
			t.Errorf("suggestions of the deleted device: %s", got)
		}
		if got := countState(dev("1")); got != "0" {
			t.Errorf("state rows after delete: %s", got)
		}
		// Changed id: link, proof and suggestion follow
		if err := database.ChangePeerID(dev("2"), dev("9"), "test"); err != nil {
			t.Fatal(err)
		}
		if got := link("002"); got != dev("9")+"|registered|"+dev("9")+"|acme" {
			t.Errorf("after the id changed: %q", got)
		}
		for _, a := range []string{"002", "005"} {
			if rev(a) == "1" {
				t.Errorf("agent %s: the new id left its revision", a)
			}
		}
		if got := count(`SELECT CAST(COUNT(*) AS TEXT) FROM wazuh_link_suggestions WHERE device_id = $1`, dev("9")); got != "1" {
			t.Errorf("suggestions after the id changed: %s", got)
		}
		if before, after := countState(dev("2")), countState(dev("9")); before != "0" || after != "3" {
			t.Errorf("state rows after rename, old/new: %s/%s", before, after)
		}
		// Kept values of a Wazuh connection and a field of people's
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS device_field_defs (id BIGINT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT '',
			field_key TEXT NOT NULL, label TEXT NOT NULL, type TEXT NOT NULL, kept_by TEXT NOT NULL DEFAULT '')`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS device_field_values (field_id BIGINT NOT NULL, device_id TEXT NOT NULL,
			value TEXT NOT NULL, PRIMARY KEY (field_id, device_id))`)
		if _, ok := database.(*PostgresDB); ok {
			wazuhExec(t, database, `ALTER TABLE device_field_defs ADD COLUMN IF NOT EXISTS kept_by TEXT NOT NULL DEFAULT ''`)
		}
		kept := 970000000 + time.Now().UnixNano()%1000000*2
		people := kept + 1
		t.Cleanup(func() { wazuhExec(t, database, `DELETE FROM device_field_defs WHERE id IN ($1, $2)`, kept, people) })
		wazuhExec(t, database, `INSERT INTO device_field_defs (id, field_key, label, type, kept_by) VALUES ($1, $2, 'Agent', 'text', $3)`,
			kept, "wz_agent_"+suffix, "wazuh:"+conn)
		wazuhExec(t, database, `INSERT INTO device_field_defs (id, field_key, label, type) VALUES ($1, $2, 'Note', 'text')`, people, "wz_note_"+suffix)
		for _, d := range []string{dev("3"), dev("9")} {
			wazuhExec(t, database, `INSERT INTO device_field_values (field_id, device_id, value) VALUES ($1, $2, 'Active'), ($3, $2, 'note')`, kept, d, people)
		}
		values := func(d string) string {
			return wazuhRow(t, database, `SELECT CAST(COUNT(*) AS TEXT) || '/' || CAST(COALESCE(SUM(CASE WHEN field_id = $2 THEN 1 ELSE 0 END), 0) AS TEXT)
				FROM device_field_values WHERE device_id = $1 AND field_id IN ($2, $3)`, d, kept, people)
		}
		// A new organization: the link ends, the proof stays (the sync may
		// prove it again for the new organization), the kept value goes
		if err := database.AssignDeviceToOrg(&OrgDevice{OrgID: org.ID, DeviceID: dev("3")}); err != nil {
			t.Fatal(err)
		}
		if got := count(`SELECT CAST(COUNT(*) AS TEXT) FROM wazuh_link_suggestions WHERE device_id = $1 AND state = 'open'`, dev("3")); got != "0" {
			t.Errorf("open suggestions of the moved device: %s", got)
		}
		if got := countState(dev("3")); got != "0" {
			t.Errorf("state rows after an organization move: %s", got)
		}
		if got := values(dev("3")); got != "1/0" {
			t.Errorf("values of the moved device (all/kept): %s", got)
		}
		if got := values(dev("9")); got != "2/1" {
			t.Errorf("values of a device that stayed (all/kept): %s", got)
		}
		if got := link("003"); got != "||"+dev("3")+"|" {
			t.Errorf("after the move: %q", got)
		}
		// Assigning the same organization again changes nothing
		wazuhExec(t, database, `UPDATE wazuh_agents SET device_id = $1, link_kind = 'registered' WHERE connection_id = $2 AND agent_id = '003'`, dev("3"), conn)
		if err := database.AssignDeviceToOrg(&OrgDevice{OrgID: org.ID, DeviceID: dev("3"), Department: "IT"}); err != nil {
			t.Fatal(err)
		}
		if got := link("003"); !strings.HasPrefix(got, dev("3")+"|registered") {
			t.Errorf("a repeated assignment ended the link: %q", got)
		}
		if err := database.UnassignDeviceFromOrg(org.ID, dev("3")); err != nil {
			t.Fatal(err)
		}
		if got := link("003"); !strings.HasPrefix(got, "||") {
			t.Errorf("after leaving the organization: %q", got)
		}
	})
}

// The alerts imported from Wazuh belong to the device row too: a deleted
// device's alerts go (a new device with the id inherits none), a changed
// id is followed, and a device that changes organization loses the
// alerts of organizations' connections while those of server-wide
// connections take its new organization, or none when it leaves.
func TestDeviceLifecycleActsOnWazuhAlerts(t *testing.T) {
	panelGroupStores(t, func(t *testing.T, database Database) {
		suffix := strings.NewReplacer("/", "", "_", "").Replace(t.Name())
		if len(suffix) > 20 {
			suffix = suffix[len(suffix)-20:]
		}
		dev := func(n string) string { return "wa" + n + suffix }
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_agents (connection_id TEXT NOT NULL, agent_id TEXT NOT NULL, org_id TEXT,
			device_id TEXT NOT NULL DEFAULT '', link_kind TEXT NOT NULL DEFAULT '', linked_ms BIGINT NOT NULL DEFAULT 0,
			linked_by TEXT NOT NULL DEFAULT '', registered_device_id TEXT NOT NULL DEFAULT '', reported_device_id TEXT NOT NULL DEFAULT '',
			label_device_id TEXT NOT NULL DEFAULT '', rev BIGINT NOT NULL DEFAULT 1, first_seen_ms BIGINT NOT NULL DEFAULT 0,
			last_seen_ms BIGINT NOT NULL DEFAULT 0, PRIMARY KEY (connection_id, agent_id))`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_link_suggestions (connection_id TEXT NOT NULL, agent_id TEXT NOT NULL,
			device_id TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', PRIMARY KEY (connection_id, agent_id, device_id))`)
		wazuhExec(t, database, `CREATE TABLE IF NOT EXISTS wazuh_alerts (connection_id TEXT NOT NULL, manager TEXT NOT NULL, alert_id TEXT NOT NULL,
			time_ms BIGINT NOT NULL, first_ms BIGINT NOT NULL, last_ms BIGINT NOT NULL, imported_ms BIGINT NOT NULL, level INTEGER NOT NULL,
			device_id TEXT NOT NULL DEFAULT '', org_id TEXT, org_scope INTEGER NOT NULL DEFAULT 0)`)
		conn := "wza" + suffix
		t.Cleanup(func() { wazuhExec(t, database, `DELETE FROM wazuh_alerts WHERE connection_id = $1`, conn) })
		org := &Organization{ID: "oa" + suffix, Name: "Org a " + suffix, Slug: "oa" + strings.ToLower(suffix), Settings: "{}",
			CreatedAt: httpx.TimeOf(time.Now().UTC())}
		if err := database.CreateOrganization(org); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = database.DeleteOrganization(org.ID)
			for _, n := range []string{"1", "2", "3", "9"} {
				_ = database.HardDeletePeer(dev(n))
			}
		})
		alert := func(id, device string, orgScope int, orgID any) {
			wazuhExec(t, database, `INSERT INTO wazuh_alerts (connection_id, manager, alert_id, time_ms, first_ms, last_ms, imported_ms, level,
				device_id, org_id, org_scope) VALUES ($1, 'm', $2, 1, 1, 1, 1, 10, $3, $4, $5)`, conn, id, device, orgID, orgScope)
		}
		rows := func(device string) string {
			return wazuhRow(t, database, `SELECT CAST(COUNT(*) AS TEXT) || '/' || COALESCE(MAX(org_id), '-') FROM wazuh_alerts
				WHERE connection_id = $1 AND device_id = $2`, conn, device)
		}
		for _, n := range []string{"1", "2", "3"} {
			if err := database.UpsertPeer(&Peer{ID: dev(n), UUID: "ua" + n + suffix}); err != nil {
				t.Fatal(err)
			}
		}
		alert("1.1", dev("1"), 0, nil)
		alert("2.1", dev("2"), 0, nil)
		alert("3.1", dev("3"), 1, "old-org")
		alert("3.2", dev("3"), 0, nil)
		// Deleted: its alerts go; a new device with the id inherits none
		if err := database.DeletePeer(dev("1")); err != nil {
			t.Fatal(err)
		}
		if got := rows(dev("1")); got != "0/-" {
			t.Errorf("after delete: %s", got)
		}
		// Changed id: its alerts follow
		if err := database.ChangePeerID(dev("2"), dev("9"), "test"); err != nil {
			t.Fatal(err)
		}
		if got := rows(dev("9")); got != "1/-" {
			t.Errorf("after the id changed: %s (old id %s)", got, rows(dev("2")))
		}
		// A new organization: the organization connection's alert goes,
		// the server-wide one takes the organization
		if err := database.AssignDeviceToOrg(&OrgDevice{OrgID: org.ID, DeviceID: dev("3")}); err != nil {
			t.Fatal(err)
		}
		if got := rows(dev("3")); got != "1/"+org.ID {
			t.Errorf("after the move: %s", got)
		}
		if err := database.UnassignDeviceFromOrg(org.ID, dev("3")); err != nil {
			t.Fatal(err)
		}
		if got := rows(dev("3")); got != "1/-" {
			t.Errorf("after leaving the organization: %s", got)
		}
	})
}
