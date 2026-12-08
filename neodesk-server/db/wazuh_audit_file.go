package db

import (
	"fmt"
	"strings"
)

// wazuhAuditFileQuery finds a Wazuh agent of the device that NeoDesk
// manages through a connection that is on and has its switch audit_file
// on: one NeoDesk registered (wazuh_registrations, written by the
// console's agent job) or one someone else installed that NeoDesk took
// over ("Let NeoDesk manage it", a confirmed row of wazuh_adoptions). Its
// NeoDesk block names the file, and the confirmation of the takeover says
// so. Such a device writes the device audit file without an access rule
// saying so. The query takes the device's id twice.
const wazuhAuditFileQuery = `SELECT COUNT(*) FROM wazuh_connections c WHERE c.enabled = 1 AND c.audit_file = 1 AND (
	EXISTS (SELECT 1 FROM wazuh_registrations r WHERE r.connection_id = c.id AND r.device_id = %[1]s)
	OR EXISTS (SELECT 1 FROM wazuh_adoptions a WHERE a.connection_id = c.id AND a.pending = 0 AND a.device_id = %[2]s))`

// noWazuhTable reports the error of a database where the console never
// set up its Wazuh tables, or has them from before the switch: SQLite's
// "no such table" and "no such column", PostgreSQL's "does not exist".
func noWazuhTable(err error) bool {
	return noRulesTable(err) || strings.Contains(err.Error(), "no such column")
}

// WazuhAuditFileWanted reports whether the device's Wazuh agent is one
// NeoDesk manages through a connection whose switch audit_file is on;
// false without the console's Wazuh tables.
func (s *SQLiteDB) WazuhAuditFileWanted(deviceID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int
	if err := s.db.QueryRow(fmt.Sprintf(wazuhAuditFileQuery, "?", "?"), deviceID, deviceID).Scan(&n); err != nil {
		if noWazuhTable(err) {
			return false, nil
		}
		return false, fmt.Errorf("db: WazuhAuditFileWanted: %w", err)
	}
	return n > 0, nil
}

// WazuhAuditFileWanted reports whether the device's Wazuh agent is one
// NeoDesk manages through a connection whose switch audit_file is on;
// false without the console's Wazuh tables.
func (pg *PostgresDB) WazuhAuditFileWanted(deviceID string) (bool, error) {
	var n int
	if err := pg.pool.QueryRow(pg.ctx, fmt.Sprintf(wazuhAuditFileQuery, "$1", "$1"), deviceID).Scan(&n); err != nil {
		if noWazuhTable(err) {
			return false, nil
		}
		return false, fmt.Errorf("db: WazuhAuditFileWanted: %w", err)
	}
	return n > 0, nil
}
