package db

import (
	"fmt"
	"strings"
)

// wazuhAuditFileQuery finds a registration NeoDesk made for the device's
// Wazuh agent (wazuh_registrations, written by the console's agent job)
// on a connection that is on and has its switch audit_file on: such a
// device writes the device audit file without an access rule saying so.
const wazuhAuditFileQuery = `SELECT COUNT(*) FROM wazuh_registrations r JOIN wazuh_connections c ON c.id = r.connection_id
	WHERE c.enabled = 1 AND c.audit_file = 1 AND r.device_id = `

// noWazuhTable reports the error of a database where the console never
// set up its Wazuh tables, or has them from before the switch: SQLite's
// "no such table" and "no such column", PostgreSQL's "does not exist".
func noWazuhTable(err error) bool {
	return noRulesTable(err) || strings.Contains(err.Error(), "no such column")
}

// WazuhAuditFileWanted reports whether the device's Wazuh agent is one
// NeoDesk registered through a connection whose switch audit_file is on;
// false without the console's Wazuh tables.
func (s *SQLiteDB) WazuhAuditFileWanted(deviceID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int
	if err := s.db.QueryRow(wazuhAuditFileQuery+`?`, deviceID).Scan(&n); err != nil {
		if noWazuhTable(err) {
			return false, nil
		}
		return false, fmt.Errorf("db: WazuhAuditFileWanted: %w", err)
	}
	return n > 0, nil
}

// WazuhAuditFileWanted reports whether the device's Wazuh agent is one
// NeoDesk registered through a connection whose switch audit_file is on;
// false without the console's Wazuh tables.
func (pg *PostgresDB) WazuhAuditFileWanted(deviceID string) (bool, error) {
	var n int
	if err := pg.pool.QueryRow(pg.ctx, wazuhAuditFileQuery+`$1`, deviceID).Scan(&n); err != nil {
		if noWazuhTable(err) {
			return false, nil
		}
		return false, fmt.Errorf("db: WazuhAuditFileWanted: %w", err)
	}
	return n > 0, nil
}
