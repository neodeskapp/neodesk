package db

import (
	"context"
	"database/sql"

	"github.com/jackc/pgx/v5"
)

// The console keeps the links of Wazuh agents to devices in wazuh_agents
// (console/wazuh), with the open and rejected suggestions in
// wazuh_link_suggestions. A link belongs to the device row, not to its
// public id, so the device's lifecycle acts on them in its own
// transaction:
//
//	deleted         its links end, the proofs naming it and its
//	                suggestions go: a new device with the same id later
//	                inherits nothing
//	id changed      links, proofs and suggestions follow the new id
//	organization    its links end: a link is only good for the
//	changed         organization it was made in (the console checks
//	                that again when it reads them); the values of the
//	                device fields Wazuh keeps go with them
//
// The alerts the console imported from Wazuh (wazuh_alerts) belong to
// the device row the same way: a deleted device's alerts go, a changed id
// is followed, and a device that changes organization loses the alerts of
// organizations' connections (it leaves their scope) while those of
// server-wide connections take its new organization.
//
// Every statement that changes an agent's row moves its revision on, so
// a console write that read the row before (it writes only against the
// revision it read) changes nothing.
//
// A database the console never set up has no such tables: then nothing
// happens.

// wazuhEndLinks ends the links of the devices a condition selects; the
// row's organization becomes the connection's (NULL for a connection of
// the server), and the row's revision moves on so a write that read it
// before changes nothing.
const wazuhEndLinks = `UPDATE wazuh_agents SET device_id = '', link_kind = '', linked_ms = 0, linked_by = '', rev = rev + 1,
	org_id = (SELECT c.org_id FROM wazuh_connections c WHERE c.id = wazuh_agents.connection_id) WHERE device_id <> '' AND `

// wazuhDeviceDeleted are the statements for a deleted device ($1 its id).
var wazuhDeviceDeleted = []string{
	wazuhEndLinks + `device_id = $1`,
	`DELETE FROM wazuh_device_state WHERE device_id = $1`,
	wazuhKeptValues + `device_id = $1`,
	`UPDATE wazuh_agents SET registered_device_id = '', rev = rev + 1 WHERE registered_device_id = $1`,
	`UPDATE wazuh_agents SET reported_device_id = '', rev = rev + 1 WHERE reported_device_id = $1`,
	`DELETE FROM wazuh_link_suggestions WHERE device_id = $1`,
	`DELETE FROM wazuh_alerts WHERE device_id = $1`,
}

// wazuhDeviceRenamed are the statements for a changed id ($1 the new id,
// $2 the old one).
var wazuhDeviceRenamed = []string{
	`UPDATE wazuh_agents SET device_id = $1, rev = rev + 1 WHERE device_id = $2`,
	`UPDATE wazuh_device_state SET device_id = $1 WHERE device_id = $2`,
	`UPDATE wazuh_agents SET registered_device_id = $1, rev = rev + 1 WHERE registered_device_id = $2`,
	`UPDATE wazuh_agents SET reported_device_id = $1, rev = rev + 1 WHERE reported_device_id = $2`,
	`UPDATE wazuh_agents SET label_device_id = $1, rev = rev + 1 WHERE label_device_id = $2`,
	`DELETE FROM wazuh_link_suggestions WHERE device_id = $1`,
	`UPDATE wazuh_link_suggestions SET device_id = $1 WHERE device_id = $2`,
	`UPDATE wazuh_alerts SET device_id = $1 WHERE device_id = $2`,
}

// wazuhKeptValues are the values of the device fields Wazuh connections
// keep (console/devicefields, kept_by 'wazuh:<connection>'): a device
// that changes organization loses them with its links, so nothing a
// connection read under the old organization shows in the new one. The
// next sync writes them again from the links that fit.
const wazuhKeptValues = `DELETE FROM device_field_values WHERE field_id IN (SELECT id FROM device_field_defs WHERE kept_by LIKE 'wazuh:%') AND `

// wazuhOrgAlerts and wazuhServerAlerts select the imported alerts of
// organizations' connections and of server-wide ones (the row's
// org_scope).
const (
	wazuhOrgAlerts    = `org_scope = 1 AND `
	wazuhServerAlerts = `org_scope = 0 AND `
)

// wazuhDeviceMoved ends the links of a device whose organization changed,
// clears its kept values and open suggestions, removes its alerts of
// organizations' connections and gives those of server-wide connections
// its organization now ($1 its id; org_devices holds the new organization
// or none when the statements run).
var wazuhDeviceMoved = []string{
	wazuhEndLinks + `device_id = $1`,
	`DELETE FROM wazuh_device_state WHERE device_id = $1`,
	wazuhKeptValues + `device_id = $1`,
	`DELETE FROM wazuh_link_suggestions WHERE state = 'open' AND device_id = $1`,
	`DELETE FROM wazuh_alerts WHERE ` + wazuhOrgAlerts + `device_id = $1`,
	`UPDATE wazuh_alerts SET org_id = (SELECT MIN(org_id) FROM org_devices WHERE device_id = $1) WHERE ` + wazuhServerAlerts + `device_id = $1`,
}

// wazuhOrgDevicesMoved ends the links of an organization's devices and
// clears their kept values ($1 the organization), before the
// organization lets them go.
var wazuhOrgDevicesMoved = []string{
	wazuhEndLinks + `device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
	`DELETE FROM wazuh_device_state WHERE device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
	wazuhKeptValues + `device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
	`DELETE FROM wazuh_link_suggestions WHERE state = 'open' AND device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
	`DELETE FROM wazuh_alerts WHERE ` + wazuhOrgAlerts + `device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
	`UPDATE wazuh_alerts SET org_id = NULL WHERE ` + wazuhServerAlerts + `device_id IN (SELECT device_id FROM org_devices WHERE org_id = $1)`,
}

// sqliteWazuh runs statements in a SQLite transaction; a missing table
// is no error.
func sqliteWazuh(tx *sql.Tx, stmts []string, args ...any) error {
	for _, q := range stmts {
		if _, err := tx.Exec(sqlitePlaceholders(q), args[:usedParams(q)]...); err != nil && !isMissingTable(err) {
			return err
		}
	}
	return nil
}

// pgWazuh runs statements in a PostgreSQL transaction, each in a
// savepoint so a missing table doesn't end the transaction.
func pgWazuh(ctx context.Context, tx pgx.Tx, stmts []string, args ...any) error {
	for _, q := range stmts {
		if err := pgExecInSavepoint(ctx, tx, q, args[:usedParams(q)]...); err != nil && !isMissingTable(err) {
			return err
		}
	}
	return nil
}

// sqlitePlaceholders turns $1, $2 into SQLite's ?1, ?2.
func sqlitePlaceholders(q string) string {
	out := make([]byte, 0, len(q))
	for i := 0; i < len(q); i++ {
		if q[i] == '$' && i+1 < len(q) && q[i+1] >= '1' && q[i+1] <= '9' {
			out = append(out, '?')
			continue
		}
		out = append(out, q[i])
	}
	return string(out)
}

// usedParams is the highest $n a statement names: PostgreSQL refuses
// arguments a statement doesn't use.
func usedParams(q string) int {
	n := 0
	for i := 0; i+1 < len(q); i++ {
		if q[i] == '$' && q[i+1] >= '1' && q[i+1] <= '9' {
			n = max(n, int(q[i+1]-'0'))
		}
	}
	return n
}
