package db

import (
	"encoding/json"
	"fmt"
	"log"
)

// orgSetting is an org_settings row as the update channel migration
// reads it.
type orgSetting struct {
	orgID, value string
}

// dropDevelopmentUpdateChannel takes the channel Development builds
// ("dev") out of every organization's update policy. The policy offers
// Stable and Beta only, because the apps have no development channel; a
// policy that chose Development builds leaves the channel unset, so each
// device keeps its own. The policy's other settings stay. Running it again
// changes nothing.
func dropDevelopmentUpdateChannel(rows []orgSetting, set func(orgID, key, value string) error) error {
	for _, row := range rows {
		var policy map[string]any
		if err := json.Unmarshal([]byte(row.value), &policy); err != nil || policy["channel"] != "dev" {
			continue
		}
		delete(policy, "channel")
		encoded, err := json.Marshal(policy)
		if err != nil {
			return fmt.Errorf("db: encode the update policy of %s: %w", row.orgID, err)
		}
		if err := set(row.orgID, "policy_update", string(encoded)); err != nil {
			return fmt.Errorf("db: write the update policy of %s: %w", row.orgID, err)
		}
		log.Printf("[db] update policy of organization %s: channel Development builds is no longer offered, the channel is now not set", row.orgID)
	}
	return nil
}

const updatePolicyRows = `SELECT org_id, COALESCE(value, '') FROM org_settings WHERE key = 'policy_update'`

// dropDevelopmentUpdateChannel runs the update channel migration on SQLite.
func (s *SQLiteDB) dropDevelopmentUpdateChannel() error {
	rows, err := func() ([]orgSetting, error) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		rows, err := s.db.Query(updatePolicyRows)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []orgSetting
		for rows.Next() {
			var r orgSetting
			if err := rows.Scan(&r.orgID, &r.value); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return fmt.Errorf("db: list the update policies: %w", err)
	}
	return dropDevelopmentUpdateChannel(rows, s.SetOrgSetting)
}

// dropDevelopmentUpdateChannel runs the update channel migration on
// PostgreSQL.
func (pg *PostgresDB) dropDevelopmentUpdateChannel() error {
	rows, err := pg.pool.Query(pg.ctx, updatePolicyRows)
	if err != nil {
		return fmt.Errorf("db: list the update policies: %w", err)
	}
	var out []orgSetting
	for rows.Next() {
		var r orgSetting
		if err := rows.Scan(&r.orgID, &r.value); err != nil {
			rows.Close()
			return fmt.Errorf("db: list the update policies: %w", err)
		}
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("db: list the update policies: %w", err)
	}
	return dropDevelopmentUpdateChannel(out, pg.SetOrgSetting)
}
