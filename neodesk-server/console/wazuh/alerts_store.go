package wazuh

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// The alert tables (B3). Times are milliseconds since 1970 (UTC).
//
//	wazuh_alerts      the alerts NeoDesk read from a connection's indexer,
//	                  slim: time, agent, the device the agent was linked
//	                  to when the alert was read, the organization, level,
//	                  rule, description, groups, MITRE ids, at most
//	                  MaxAlertData bytes of the alert's data, and where
//	                  the indexer keeps it. One row holds a storm: the
//	                  alerts of one Wazuh rule on one agent that came at
//	                  most StormGap apart, for at most StormSpan
//	                  (alert_count, first_ms, last_ms).
//	wazuh_alert_keys  every alert read, by connection, manager and
//	                  Wazuh's alert id, with the row that holds it: an
//	                  alert read again (the overlap, a restart, a second
//	                  instance) changes nothing. Kept AlertKeyKeep, longer
//	                  than any alert can be read again.
//	wazuh_cursors     per connection, where the poller is: the position
//	                  of the last alert read, the position of the walk
//	                  that reads the overlap again, the switch-on it
//	                  belongs to, and counters.
//
// The claim of a running poll and its record are the sync's
// (wazuh_syncs, kind SyncAlerts), as for the agent sync.
//
// raise_state says what the alert rules still have to do with a row:
// RaiseNone (nothing: an alert from before the import was switched on,
// or an alert that only joined a storm), RaisePending (the rules haven't
// seen it yet) and RaiseDone.
var alertTables = []struct{ sqlite, postgres string }{
	{`CREATE TABLE IF NOT EXISTS wazuh_alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			connection_id TEXT NOT NULL,
			manager TEXT NOT NULL,
			alert_id TEXT NOT NULL,
			time_ms INTEGER NOT NULL,
			first_ms INTEGER NOT NULL,
			last_ms INTEGER NOT NULL,
			alert_count INTEGER NOT NULL DEFAULT 1,
			imported_ms INTEGER NOT NULL,
			agent_id TEXT NOT NULL DEFAULT '',
			agent_name TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			org_id TEXT,
			level INTEGER NOT NULL,
			rule_id TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			rule_groups TEXT NOT NULL DEFAULT '',
			mitre TEXT NOT NULL DEFAULT '',
			data TEXT NOT NULL DEFAULT '',
			doc_index TEXT NOT NULL DEFAULT '',
			doc_id TEXT NOT NULL DEFAULT '',
			about_neodesk INTEGER NOT NULL DEFAULT 0,
			own_event INTEGER NOT NULL DEFAULT 0,
			hidden_count INTEGER NOT NULL DEFAULT 0,
			raise_state INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_alerts (
			id BIGSERIAL PRIMARY KEY,
			connection_id TEXT NOT NULL,
			manager TEXT NOT NULL,
			alert_id TEXT NOT NULL,
			time_ms BIGINT NOT NULL,
			first_ms BIGINT NOT NULL,
			last_ms BIGINT NOT NULL,
			alert_count INTEGER NOT NULL DEFAULT 1,
			imported_ms BIGINT NOT NULL,
			agent_id TEXT NOT NULL DEFAULT '',
			agent_name TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			org_id TEXT,
			level INTEGER NOT NULL,
			rule_id TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			rule_groups TEXT NOT NULL DEFAULT '',
			mitre TEXT NOT NULL DEFAULT '',
			data TEXT NOT NULL DEFAULT '',
			doc_index TEXT NOT NULL DEFAULT '',
			doc_id TEXT NOT NULL DEFAULT '',
			about_neodesk INTEGER NOT NULL DEFAULT 0,
			own_event INTEGER NOT NULL DEFAULT 0,
			hidden_count INTEGER NOT NULL DEFAULT 0,
			raise_state INTEGER NOT NULL DEFAULT 0
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_conn_time ON wazuh_alerts(connection_id, last_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_conn_time ON wazuh_alerts(connection_id, last_ms)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_device ON wazuh_alerts(device_id, last_ms) WHERE device_id <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_device ON wazuh_alerts(device_id, last_ms) WHERE device_id <> ''`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_storm ON wazuh_alerts(connection_id, agent_id, rule_id, last_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_storm ON wazuh_alerts(connection_id, agent_id, rule_id, last_ms)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_pending ON wazuh_alerts(connection_id, id) WHERE raise_state = 1`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_pending ON wazuh_alerts(connection_id, id) WHERE raise_state = 1`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_org ON wazuh_alerts(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alerts_org ON wazuh_alerts(org_id)`},
	{`CREATE TABLE IF NOT EXISTS wazuh_alert_keys (
			connection_id TEXT NOT NULL,
			manager TEXT NOT NULL,
			alert_id TEXT NOT NULL,
			row_id INTEGER NOT NULL,
			time_ms INTEGER NOT NULL,
			PRIMARY KEY (connection_id, manager, alert_id)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_alert_keys (
			connection_id TEXT NOT NULL,
			manager TEXT NOT NULL,
			alert_id TEXT NOT NULL,
			row_id BIGINT NOT NULL,
			time_ms BIGINT NOT NULL,
			PRIMARY KEY (connection_id, manager, alert_id)
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_alert_keys_time ON wazuh_alert_keys(time_ms)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_alert_keys_time ON wazuh_alert_keys(time_ms)`},
	{`CREATE TABLE IF NOT EXISTS wazuh_cursors (
			connection_id TEXT PRIMARY KEY,
			epoch INTEGER NOT NULL DEFAULT 0,
			indexer_url TEXT NOT NULL DEFAULT '',
			started_ms INTEGER NOT NULL DEFAULT 0,
			start_ms INTEGER NOT NULL DEFAULT 0,
			pos_ms INTEGER NOT NULL DEFAULT 0,
			pos_manager TEXT NOT NULL DEFAULT '',
			pos_id TEXT NOT NULL DEFAULT '',
			recheck_ms INTEGER NOT NULL DEFAULT 0,
			recheck_manager TEXT NOT NULL DEFAULT '',
			recheck_id TEXT NOT NULL DEFAULT '',
			caught_up_ms INTEGER NOT NULL DEFAULT 0,
			imported_count INTEGER NOT NULL DEFAULT 0,
			collapsed_count INTEGER NOT NULL DEFAULT 0,
			neodesk_count INTEGER NOT NULL DEFAULT 0,
			skipped_count INTEGER NOT NULL DEFAULT 0,
			pruned_count INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_cursors (
			connection_id TEXT PRIMARY KEY,
			epoch BIGINT NOT NULL DEFAULT 0,
			indexer_url TEXT NOT NULL DEFAULT '',
			started_ms BIGINT NOT NULL DEFAULT 0,
			start_ms BIGINT NOT NULL DEFAULT 0,
			pos_ms BIGINT NOT NULL DEFAULT 0,
			pos_manager TEXT NOT NULL DEFAULT '',
			pos_id TEXT NOT NULL DEFAULT '',
			recheck_ms BIGINT NOT NULL DEFAULT 0,
			recheck_manager TEXT NOT NULL DEFAULT '',
			recheck_id TEXT NOT NULL DEFAULT '',
			caught_up_ms BIGINT NOT NULL DEFAULT 0,
			imported_count BIGINT NOT NULL DEFAULT 0,
			collapsed_count BIGINT NOT NULL DEFAULT 0,
			neodesk_count BIGINT NOT NULL DEFAULT 0,
			skipped_count BIGINT NOT NULL DEFAULT 0,
			pruned_count BIGINT NOT NULL DEFAULT 0
		)`},
}

// What the alert rules still have to do with a row (raise_state).
const (
	RaiseNone    = 0
	RaisePending = 1
	RaiseDone    = 2
)

// ensureAlerts creates the alert tables and the import's settings column.
// The column sync_alerts existed before anything read alerts, on by
// default: when the settings column is added, the import is switched off
// on every connection in the same step, so an update starts no import
// nobody switched on.
func ensureAlerts(ctx context.Context, db *store.DB) error {
	for _, t := range alertTables {
		if _, err := db.Exec(ctx, db.Pick(t.sqlite, t.postgres)); err != nil {
			return fmt.Errorf("wazuh alerts: %w", err)
		}
	}
	return db.InTx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, db.Pick(
			`SELECT COUNT(*) FROM pragma_table_info('wazuh_connections') WHERE name = 'alert_settings'`,
			`SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'wazuh_connections' AND column_name = 'alert_settings'`)).Scan(&n); err != nil {
			return fmt.Errorf("wazuh alerts: %w", err)
		}
		if n > 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE wazuh_connections ADD COLUMN `+db.Pick("", "IF NOT EXISTS ")+`alert_settings TEXT NOT NULL DEFAULT '{}'`); err != nil {
			return fmt.Errorf("wazuh alerts: %w", err)
		}
		_, err := tx.Exec(ctx, `UPDATE wazuh_connections SET sync_alerts = 0`)
		return err
	})
}

// forgetAlerts removes what NeoDesk read of a connection's alerts: when
// the connection is deleted.
func forgetAlerts(ctx context.Context, q store.Querier, connID string) {
	for _, t := range []string{"wazuh_alerts", "wazuh_alert_keys", "wazuh_cursors"} {
		_, _ = q.Exec(ctx, `DELETE FROM `+t+` WHERE connection_id = ?`, connID)
	}
}

// The limits of the alert import.
const (
	// AlertPollEvery is how often each connection's indexer is asked.
	AlertPollEvery = 15 * time.Second
	// AlertOverlap is how far before the last alert read each poll looks
	// again, for alerts the indexer took in late.
	AlertOverlap = 2 * time.Minute
	// AlertFutureSkew is how far in the future an alert's time may be:
	// later ones wait until their time comes.
	AlertFutureSkew = 5 * time.Minute
	// AlertPageSize is how many alerts one request reads; an answer too
	// large to read is asked again in halves, down to one.
	AlertPageSize = 200
	// StormGap and StormSpan make a storm: the alerts of one Wazuh rule
	// on one agent at most StormGap apart share one row, which spans at
	// most StormSpan before the next alert starts a new one.
	StormGap  = time.Minute
	StormSpan = 10 * time.Minute
	// MaxAlertData is how many bytes of an alert's data are kept.
	MaxAlertData = 4096
	// AlertKeyKeep is how long the key of an alert read is kept: longer
	// than the overlap and the longest backfill, the only ways an alert
	// is read twice.
	AlertKeyKeep = 26 * time.Hour
	// MaxAlertRows bounds the rows one connection keeps: the oldest go
	// first when there are more.
	MaxAlertRows = 200_000
	// DefaultAlertKeepDays and MaxAlertKeepDays: how long rows are kept.
	DefaultAlertKeepDays = 30
	MaxAlertKeepDays     = 365
	// MaxBackfillHours is the longest a switch-on reads back.
	MaxBackfillHours = 24
	// alertPollDeadline bounds one poll, alertPollClaim its claim.
	alertPollDeadline = 40 * time.Second
	alertPollClaim    = time.Minute
	// SyncAlerts is the kind of the alert poll in wazuh_syncs.
	SyncAlerts = "alerts"
)

// AlertSettings are the import's settings that have no column of their
// own (alert_settings): how long rows are kept, how far a switch-on reads
// back, and the switch-on the cursor belongs to. The switch is
// sync_alerts and the lowest level min_level, columns since #873.
type AlertSettings struct {
	KeepDays      int `json:"keep_days"`
	BackfillHours int `json:"backfill_hours"`
	// Epoch moves on with every switch-on: a cursor of another epoch is
	// from before and starts afresh.
	Epoch int64 `json:"epoch"`
}

func readAlertSettings(raw string) AlertSettings {
	st := AlertSettings{KeepDays: DefaultAlertKeepDays}
	_ = json.Unmarshal([]byte(raw), &st)
	if st.KeepDays < 1 || st.KeepDays > MaxAlertKeepDays {
		st.KeepDays = DefaultAlertKeepDays
	}
	if st.BackfillHours < 0 || st.BackfillHours > MaxBackfillHours {
		st.BackfillHours = 0
	}
	return st
}

func (s *Service) alertSettings(ctx context.Context, q store.Querier, id string) (AlertSettings, error) {
	var raw string
	err := q.QueryRow(ctx, `SELECT alert_settings FROM wazuh_connections WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertSettings{}, ErrNotFound
	}
	if err != nil {
		return AlertSettings{}, err
	}
	return readAlertSettings(raw), nil
}

// cursor is a row of wazuh_cursors.
type cursor struct {
	Epoch      int64
	IndexerURL string
	// StartedMS is when the import was switched on, StartMS the time it
	// reads from: StartedMS, or BackfillHours before it. Nothing before
	// StartMS is read, also not by the overlap's walk.
	StartedMS int64
	StartMS   int64
	Pos       AlertPos
	// Recheck is where the walk over the overlap is; zero when it starts
	// at the overlap's beginning with the next poll.
	Recheck    AlertPos
	CaughtUpMS int64
	Imported   int64
	Collapsed  int64
	NeoDesk    int64
	Skipped    int64
	Pruned     int64
}

func loadCursor(ctx context.Context, q store.Querier, connID string) (*cursor, error) {
	var c cursor
	err := q.QueryRow(ctx, `SELECT epoch, indexer_url, started_ms, start_ms, pos_ms, pos_manager, pos_id, recheck_ms, recheck_manager, recheck_id,
		caught_up_ms, imported_count, collapsed_count, neodesk_count, skipped_count, pruned_count FROM wazuh_cursors WHERE connection_id = ?`, connID).
		Scan(&c.Epoch, &c.IndexerURL, &c.StartedMS, &c.StartMS, &c.Pos.TimeMS, &c.Pos.Manager, &c.Pos.ID, &c.Recheck.TimeMS, &c.Recheck.Manager, &c.Recheck.ID,
			&c.CaughtUpMS, &c.Imported, &c.Collapsed, &c.NeoDesk, &c.Skipped, &c.Pruned)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// AlertRow is a row of wazuh_alerts.
type AlertRow struct {
	ID           int64
	ConnectionID string
	Manager      string
	AlertID      string
	TimeMS       int64
	FirstMS      int64
	LastMS       int64
	Count        int64
	ImportedMS   int64
	AgentID      string
	AgentName    string
	DeviceID     string
	OrgID        string
	Level        int
	RuleID       string
	Description  string
	Groups       []string
	MITRE        []string
	Data         string
	DocIndex     string
	DocID        string
	// AboutNeoDesk: the alert is about an event NeoDesk sent to Wazuh;
	// OwnEvent: sent by this installation.
	AboutNeoDesk bool
	OwnEvent     bool
	Hidden       int
	RaiseState   int
}

const alertColumns = `id, connection_id, manager, alert_id, time_ms, first_ms, last_ms, alert_count, imported_ms, agent_id, agent_name,
	device_id, org_id, level, rule_id, description, rule_groups, mitre, data, doc_index, doc_id, about_neodesk, own_event, hidden_count, raise_state`

func scanAlert(row scanner) (*AlertRow, error) {
	var a AlertRow
	var org sql.NullString
	var groups, mitre string
	var about, own int
	if err := row.Scan(&a.ID, &a.ConnectionID, &a.Manager, &a.AlertID, &a.TimeMS, &a.FirstMS, &a.LastMS, &a.Count, &a.ImportedMS,
		&a.AgentID, &a.AgentName, &a.DeviceID, &org, &a.Level, &a.RuleID, &a.Description, &groups, &mitre, &a.Data, &a.DocIndex,
		&a.DocID, &about, &own, &a.Hidden, &a.RaiseState); err != nil {
		return nil, err
	}
	a.OrgID, a.AboutNeoDesk, a.OwnEvent = org.String, about != 0, own != 0
	a.Groups, a.MITRE = splitList(groups), splitList(mitre)
	return &a, nil
}

// splitList reads a list stored as ",a,b,": the commas around each name
// let a filter match one whole name with LIKE.
func splitList(s string) []string {
	out := []string{}
	for _, v := range strings.Split(strings.Trim(s, ","), ",") {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func joinList(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return "," + strings.Join(list, ",") + ","
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
