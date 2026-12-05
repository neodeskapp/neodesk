package wazuh

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// The table. Times are milliseconds since 1970 (UTC).
//
//	wazuh_connections  the Wazuh servers NeoDesk is connected to: scope,
//	                   addresses, users with their sealed passwords, CA
//	                   certificates, what is kept in sync, the request
//	                   budget, and what the last test found
var tables = []struct{ sqlite, postgres string }{
	{`CREATE TABLE IF NOT EXISTS wazuh_connections (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL DEFAULT 'server',
			org_id TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			api_url TEXT NOT NULL,
			api_user TEXT NOT NULL DEFAULT '',
			api_password_sealed TEXT NOT NULL DEFAULT '',
			indexer_url TEXT NOT NULL DEFAULT '',
			indexer_user TEXT NOT NULL DEFAULT '',
			indexer_password_sealed TEXT NOT NULL DEFAULT '',
			ca_certs TEXT NOT NULL DEFAULT '',
			dashboard_url TEXT NOT NULL DEFAULT '',
			min_level INTEGER NOT NULL DEFAULT 7,
			sync_agents INTEGER NOT NULL DEFAULT 1,
			sync_alerts INTEGER NOT NULL DEFAULT 1,
			sync_vulnerabilities INTEGER NOT NULL DEFAULT 1,
			sync_sca INTEGER NOT NULL DEFAULT 1,
			sync_inventory INTEGER NOT NULL DEFAULT 1,
			request_budget INTEGER NOT NULL DEFAULT 30,
			version TEXT NOT NULL DEFAULT '',
			cluster_name TEXT NOT NULL DEFAULT '',
			detected_ms INTEGER NOT NULL DEFAULT 0,
			last_test_ms INTEGER NOT NULL DEFAULT 0,
			last_test_ok INTEGER NOT NULL DEFAULT 0,
			last_test TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_connections (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL DEFAULT 'server',
			org_id TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			api_url TEXT NOT NULL,
			api_user TEXT NOT NULL DEFAULT '',
			api_password_sealed TEXT NOT NULL DEFAULT '',
			indexer_url TEXT NOT NULL DEFAULT '',
			indexer_user TEXT NOT NULL DEFAULT '',
			indexer_password_sealed TEXT NOT NULL DEFAULT '',
			ca_certs TEXT NOT NULL DEFAULT '',
			dashboard_url TEXT NOT NULL DEFAULT '',
			min_level INTEGER NOT NULL DEFAULT 7,
			sync_agents INTEGER NOT NULL DEFAULT 1,
			sync_alerts INTEGER NOT NULL DEFAULT 1,
			sync_vulnerabilities INTEGER NOT NULL DEFAULT 1,
			sync_sca INTEGER NOT NULL DEFAULT 1,
			sync_inventory INTEGER NOT NULL DEFAULT 1,
			request_budget INTEGER NOT NULL DEFAULT 30,
			version TEXT NOT NULL DEFAULT '',
			cluster_name TEXT NOT NULL DEFAULT '',
			detected_ms BIGINT NOT NULL DEFAULT 0,
			last_test_ms BIGINT NOT NULL DEFAULT 0,
			last_test_ok INTEGER NOT NULL DEFAULT 0,
			last_test TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_connections_org ON wazuh_connections(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_connections_org ON wazuh_connections(org_id)`},
}

// Ensure creates the table when it is missing. Running it again changes
// nothing.
func Ensure(ctx context.Context, db *store.DB) error {
	for _, t := range tables {
		if _, err := db.Exec(ctx, db.Pick(t.sqlite, t.postgres)); err != nil {
			return fmt.Errorf("wazuh: %w", err)
		}
	}
	return nil
}

// Scopes of a connection.
const (
	ScopeServer       = "server"
	ScopeOrganization = "organization"
)

// Connection is a row of wazuh_connections.
type Connection struct {
	ID string
	// Scope is ScopeServer or ScopeOrganization; OrgID names the
	// organization of the second.
	Scope   string
	OrgID   string
	Name    string
	Enabled bool

	APIURL            string
	APIUser           string
	APIPasswordSealed string

	IndexerURL            string
	IndexerUser           string
	IndexerPasswordSealed string

	// CACerts are PEM certificates the API's and the indexer's
	// certificates are checked against; "" is the system's.
	CACerts      string
	DashboardURL string

	// MinLevel is the lowest level of the alerts NeoDesk reads.
	MinLevel int
	Sync     SyncSwitches
	// Budget is how many requests the connection sends a minute.
	Budget int

	// What the last test found
	Version     string
	ClusterName string
	DetectedMS  int64
	LastTestMS  int64
	LastTestOK  bool
	LastTest    string

	CreatedBy string
	CreatedMS int64
	UpdatedMS int64
}

// SyncSwitches say what NeoDesk keeps in sync with a connection.
type SyncSwitches struct {
	Agents          bool `json:"agents"`
	Alerts          bool `json:"alerts"`
	Vulnerabilities bool `json:"vulnerabilities"`
	SCA             bool `json:"sca"`
	Inventory       bool `json:"inventory"`
}

const columns = `id, scope, org_id, name, enabled, api_url, api_user, api_password_sealed, indexer_url, indexer_user,
	indexer_password_sealed, ca_certs, dashboard_url, min_level, sync_agents, sync_alerts, sync_vulnerabilities, sync_sca,
	sync_inventory, request_budget, version, cluster_name, detected_ms, last_test_ms, last_test_ok, last_test, created_by,
	created_ms, updated_ms`

type scanner interface{ Scan(dest ...any) error }

func scanConnection(row scanner) (*Connection, error) {
	var c Connection
	var enabled, agents, alerts, vulns, sca, inventory, ok int
	err := row.Scan(&c.ID, &c.Scope, &c.OrgID, &c.Name, &enabled, &c.APIURL, &c.APIUser, &c.APIPasswordSealed, &c.IndexerURL,
		&c.IndexerUser, &c.IndexerPasswordSealed, &c.CACerts, &c.DashboardURL, &c.MinLevel, &agents, &alerts, &vulns, &sca,
		&inventory, &c.Budget, &c.Version, &c.ClusterName, &c.DetectedMS, &c.LastTestMS, &ok, &c.LastTest, &c.CreatedBy,
		&c.CreatedMS, &c.UpdatedMS)
	if err != nil {
		return nil, err
	}
	c.Enabled, c.LastTestOK = enabled != 0, ok != 0
	c.Sync = SyncSwitches{Agents: agents != 0, Alerts: alerts != 0, Vulnerabilities: vulns != 0, SCA: sca != 0, Inventory: inventory != 0}
	return &c, nil
}

// ErrNotFound is the answer for a connection that is not there.
var ErrNotFound = errors.New("wazuh: connection not found")

func loadConnection(ctx context.Context, q store.Querier, id string) (*Connection, error) {
	c, err := scanConnection(q.QueryRow(ctx, `SELECT `+columns+` FROM wazuh_connections WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func listConnections(ctx context.Context, q store.Querier) ([]*Connection, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` FROM wazuh_connections ORDER BY created_ms, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Connection{}
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func insertConnection(ctx context.Context, q store.Querier, c *Connection) error {
	_, err := q.Exec(ctx, `INSERT INTO wazuh_connections (`+columns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Scope, c.OrgID, c.Name, boolInt(c.Enabled), c.APIURL, c.APIUser, c.APIPasswordSealed, c.IndexerURL,
		c.IndexerUser, c.IndexerPasswordSealed, c.CACerts, c.DashboardURL, c.MinLevel, boolInt(c.Sync.Agents),
		boolInt(c.Sync.Alerts), boolInt(c.Sync.Vulnerabilities), boolInt(c.Sync.SCA), boolInt(c.Sync.Inventory), c.Budget,
		c.Version, c.ClusterName, c.DetectedMS, c.LastTestMS, boolInt(c.LastTestOK), c.LastTest, c.CreatedBy, c.CreatedMS,
		c.UpdatedMS)
	return err
}

// updateSettings writes what people set; what the test found has its own
// statement.
func updateSettings(ctx context.Context, q store.Querier, c *Connection) error {
	_, err := q.Exec(ctx, `UPDATE wazuh_connections SET scope = ?, org_id = ?, name = ?, enabled = ?, api_url = ?, api_user = ?,
		api_password_sealed = ?, indexer_url = ?, indexer_user = ?, indexer_password_sealed = ?, ca_certs = ?, dashboard_url = ?,
		min_level = ?, sync_agents = ?, sync_alerts = ?, sync_vulnerabilities = ?, sync_sca = ?, sync_inventory = ?,
		request_budget = ?, updated_ms = ? WHERE id = ?`,
		c.Scope, c.OrgID, c.Name, boolInt(c.Enabled), c.APIURL, c.APIUser, c.APIPasswordSealed, c.IndexerURL, c.IndexerUser,
		c.IndexerPasswordSealed, c.CACerts, c.DashboardURL, c.MinLevel, boolInt(c.Sync.Agents), boolInt(c.Sync.Alerts),
		boolInt(c.Sync.Vulnerabilities), boolInt(c.Sync.SCA), boolInt(c.Sync.Inventory), c.Budget, c.UpdatedMS, c.ID)
	return err
}

// updateFindings writes what a test found.
func updateFindings(ctx context.Context, q store.Querier, c *Connection) error {
	_, err := q.Exec(ctx, `UPDATE wazuh_connections SET version = ?, cluster_name = ?, detected_ms = ?, last_test_ms = ?,
		last_test_ok = ?, last_test = ? WHERE id = ?`,
		c.Version, c.ClusterName, c.DetectedMS, c.LastTestMS, boolInt(c.LastTestOK), c.LastTest, c.ID)
	return err
}

func deleteConnection(ctx context.Context, q store.Querier, id string) error {
	_, err := q.Exec(ctx, `DELETE FROM wazuh_connections WHERE id = ?`, id)
	return err
}
