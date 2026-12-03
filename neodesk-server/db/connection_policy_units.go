package db

import "fmt"

// connectionPolicyMinutes names the durations of every organization's
// connection policy with their unit (the formats standard): the session
// length and the idle lock are minutes, stored as max_session_duration and
// idle_lock_timeout before and as max_session_duration_minutes and
// idle_lock_timeout_minutes now. The policy is JSON that json.Marshal
// wrote, so a member is "name": without a space. Running it again changes
// nothing.
const connectionPolicyMinutes = `UPDATE org_settings
	SET value = REPLACE(REPLACE(value, '"max_session_duration":', '"max_session_duration_minutes":'),
		'"idle_lock_timeout":', '"idle_lock_timeout_minutes":')
	WHERE key = 'policy_connection'`

// nameConnectionPolicyMinutes runs connectionPolicyMinutes on SQLite.
func (s *SQLiteDB) nameConnectionPolicyMinutes() error {
	if _, err := s.db.Exec(connectionPolicyMinutes); err != nil {
		return fmt.Errorf("db: name the minutes of the connection policies: %w", err)
	}
	return nil
}

// nameConnectionPolicyMinutes runs connectionPolicyMinutes on PostgreSQL.
func (pg *PostgresDB) nameConnectionPolicyMinutes() error {
	if _, err := pg.pool.Exec(pg.ctx, connectionPolicyMinutes); err != nil {
		return fmt.Errorf("db: name the minutes of the connection policies: %w", err)
	}
	return nil
}
