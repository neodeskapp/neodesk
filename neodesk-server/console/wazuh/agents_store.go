package wazuh

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// The agent tables. Times are milliseconds since 1970 (UTC).
//
//	wazuh_agents            the agents of each connection as the last sync
//	                        read them, each with the device it is linked
//	                        to, how it was linked and the organization of
//	                        the row
//	wazuh_link_suggestions  devices that may be an agent's, scored, open
//	                        or rejected by a person
//	wazuh_syncs             per connection and kind of sync: when it last
//	                        ran and succeeded, how long it took, what it
//	                        cost, its error, and the claim of a running one
//
// Every value in wazuh_agents that comes from Wazuh passed a strict
// pattern first (W36): one that didn't is stored empty and counted in
// hidden_count. An agent Wazuh no longer lists is marked gone (gone_ms)
// by a complete sync and removed after AgentGrace; a sync that read only
// part of the list marks nothing.
//
// org_id is written with the row: a connection of an organization writes
// its organization into every row, a connection of the server writes the
// organization of the linked device, NULL while the agent is not linked
// (design rule 7). wazuh_link_suggestions carries the device's.
var agentTables = []struct{ sqlite, postgres string }{
	{`CREATE TABLE IF NOT EXISTS wazuh_agents (
			connection_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			org_id TEXT,
			name TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			register_ip TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			os_platform TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			os_arch TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			version_num INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT '',
			last_keepalive_ms INTEGER NOT NULL DEFAULT 0,
			registered_ms INTEGER NOT NULL DEFAULT 0,
			agent_groups TEXT NOT NULL DEFAULT '',
			node TEXT NOT NULL DEFAULT '',
			group_config TEXT NOT NULL DEFAULT '',
			hidden_count INTEGER NOT NULL DEFAULT 0,
			label_device_id TEXT NOT NULL DEFAULT '',
			label_read_ms INTEGER NOT NULL DEFAULT 0,
			registered_device_id TEXT NOT NULL DEFAULT '',
			reported_device_id TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			link_kind TEXT NOT NULL DEFAULT '',
			linked_ms INTEGER NOT NULL DEFAULT 0,
			linked_by TEXT NOT NULL DEFAULT '',
			refused_proof TEXT NOT NULL DEFAULT '',
			first_seen_ms INTEGER NOT NULL,
			last_seen_ms INTEGER NOT NULL,
			gone_ms INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (connection_id, agent_id)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_agents (
			connection_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			org_id TEXT,
			name TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			register_ip TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			os_platform TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			os_arch TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			version_num BIGINT NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT '',
			last_keepalive_ms BIGINT NOT NULL DEFAULT 0,
			registered_ms BIGINT NOT NULL DEFAULT 0,
			agent_groups TEXT NOT NULL DEFAULT '',
			node TEXT NOT NULL DEFAULT '',
			group_config TEXT NOT NULL DEFAULT '',
			hidden_count INTEGER NOT NULL DEFAULT 0,
			label_device_id TEXT NOT NULL DEFAULT '',
			label_read_ms BIGINT NOT NULL DEFAULT 0,
			registered_device_id TEXT NOT NULL DEFAULT '',
			reported_device_id TEXT NOT NULL DEFAULT '',
			device_id TEXT NOT NULL DEFAULT '',
			link_kind TEXT NOT NULL DEFAULT '',
			linked_ms BIGINT NOT NULL DEFAULT 0,
			linked_by TEXT NOT NULL DEFAULT '',
			refused_proof TEXT NOT NULL DEFAULT '',
			first_seen_ms BIGINT NOT NULL,
			last_seen_ms BIGINT NOT NULL,
			gone_ms BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (connection_id, agent_id)
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_agents_device ON wazuh_agents(device_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_agents_device ON wazuh_agents(device_id)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_agents_org ON wazuh_agents(org_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_agents_org ON wazuh_agents(org_id)`},
	{`CREATE TABLE IF NOT EXISTS wazuh_link_suggestions (
			connection_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			score INTEGER NOT NULL DEFAULT 0,
			reasons TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'open',
			created_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL,
			decided_ms INTEGER NOT NULL DEFAULT 0,
			decided_by TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (connection_id, agent_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_link_suggestions (
			connection_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			score INTEGER NOT NULL DEFAULT 0,
			reasons TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'open',
			created_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL,
			decided_ms BIGINT NOT NULL DEFAULT 0,
			decided_by TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (connection_id, agent_id, device_id)
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_link_suggestions_device ON wazuh_link_suggestions(device_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_link_suggestions_device ON wazuh_link_suggestions(device_id)`},
	{`CREATE TABLE IF NOT EXISTS wazuh_syncs (
			connection_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			last_run_ms INTEGER NOT NULL DEFAULT 0,
			last_ok_ms INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			requests INTEGER NOT NULL DEFAULT 0,
			complete INTEGER NOT NULL DEFAULT 0,
			hidden_count INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT '',
			claim_token TEXT NOT NULL DEFAULT '',
			claim_until_ms INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (connection_id, kind)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_syncs (
			connection_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			last_run_ms BIGINT NOT NULL DEFAULT 0,
			last_ok_ms BIGINT NOT NULL DEFAULT 0,
			duration_ms BIGINT NOT NULL DEFAULT 0,
			requests INTEGER NOT NULL DEFAULT 0,
			complete INTEGER NOT NULL DEFAULT 0,
			hidden_count INTEGER NOT NULL DEFAULT 0,
			error TEXT NOT NULL DEFAULT '',
			claim_token TEXT NOT NULL DEFAULT '',
			claim_until_ms BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (connection_id, kind)
		)`},
}

// Link kinds: how an agent came to be linked to its device. The first
// three are proofs the sync applies by itself; the last two are a
// person's.
const (
	// LinkReported: the device reports this agent as its own (part C3).
	LinkReported = "reported"
	// LinkRegistered: NeoDesk registered the agent for the device (C1).
	LinkRegistered = "registered"
	// LinkLabel: the agent carries the label neodesk.device_id.
	LinkLabel = "label"
	// LinkConfirmed: a person confirmed a suggestion.
	LinkConfirmed = "confirmed"
	// LinkManual: a person linked the agent to a device.
	LinkManual = "manual"
)

// LinkKinds lists them, proofs first, strongest first.
var LinkKinds = []string{LinkReported, LinkRegistered, LinkLabel, LinkConfirmed, LinkManual}

// isProof reports whether a link kind is one the sync proves.
func isProof(kind string) bool {
	return kind == LinkReported || kind == LinkRegistered || kind == LinkLabel
}

// Agent states as Wazuh 4.x names them; anything else is stored empty.
var agentStates = map[string]bool{"active": true, "pending": true, "never_connected": true, "disconnected": true}

// AgentStates lists them in the order the console shows them.
var AgentStates = []string{"active", "disconnected", "pending", "never_connected"}

// AgentRow is a row of wazuh_agents.
type AgentRow struct {
	ConnectionID string
	AgentID      string
	OrgID        string
	Name         string
	IP           string
	RegisterIP   string
	OSName       string
	OSPlatform   string
	OSVersion    string
	OSArch       string
	Version      string
	VersionNum   int64
	Status       string
	// LastKeepAliveMS is 0 before the first contact and for the
	// manager's own agent, which never misses one.
	LastKeepAliveMS int64
	RegisteredMS    int64
	Groups          []string
	Node            string
	GroupConfig     string
	HiddenCount     int

	LabelDeviceID      string
	LabelReadMS        int64
	RegisteredDeviceID string
	ReportedDeviceID   string

	DeviceID string
	LinkKind string
	LinkedMS int64
	LinkedBy string
	// RefusedProof is the proof a person unlinked ("label:123"): the sync
	// doesn't apply it again while it stays the same.
	RefusedProof string

	FirstSeenMS int64
	LastSeenMS  int64
	GoneMS      int64
}

const agentColumns = `connection_id, agent_id, org_id, name, ip, register_ip, os_name, os_platform, os_version, os_arch, version,
	version_num, status, last_keepalive_ms, registered_ms, agent_groups, node, group_config, hidden_count, label_device_id, label_read_ms,
	registered_device_id, reported_device_id, device_id, link_kind, linked_ms, linked_by, refused_proof, first_seen_ms, last_seen_ms,
	gone_ms`

func scanAgent(row scanner) (*AgentRow, error) {
	var a AgentRow
	var org sql.NullString
	var groups string
	err := row.Scan(&a.ConnectionID, &a.AgentID, &org, &a.Name, &a.IP, &a.RegisterIP, &a.OSName, &a.OSPlatform, &a.OSVersion,
		&a.OSArch, &a.Version, &a.VersionNum, &a.Status, &a.LastKeepAliveMS, &a.RegisteredMS, &groups, &a.Node, &a.GroupConfig,
		&a.HiddenCount, &a.LabelDeviceID, &a.LabelReadMS, &a.RegisteredDeviceID, &a.ReportedDeviceID, &a.DeviceID, &a.LinkKind,
		&a.LinkedMS, &a.LinkedBy, &a.RefusedProof, &a.FirstSeenMS, &a.LastSeenMS, &a.GoneMS)
	if err != nil {
		return nil, err
	}
	a.OrgID = org.String
	a.Groups = splitGroups(groups)
	return &a, nil
}

func splitGroups(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// ErrAgentNotFound is the answer for an agent the connection doesn't
// have.
var ErrAgentNotFound = errors.New("wazuh: agent not found")

func loadAgent(ctx context.Context, q store.Querier, connID, agentID string) (*AgentRow, error) {
	a, err := scanAgent(q.QueryRow(ctx, `SELECT `+agentColumns+` FROM wazuh_agents WHERE connection_id = ? AND agent_id = ?`, connID, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAgentNotFound
	}
	return a, err
}

func loadAgents(ctx context.Context, q store.Querier, where string, args ...any) ([]*AgentRow, error) {
	rows, err := q.Query(ctx, `SELECT `+agentColumns+` FROM wazuh_agents WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AgentRow{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func insertAgent(ctx context.Context, q store.Querier, a *AgentRow) error {
	_, err := q.Exec(ctx, `INSERT INTO wazuh_agents (`+agentColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ConnectionID, a.AgentID, nullable(a.OrgID), a.Name, a.IP, a.RegisterIP, a.OSName, a.OSPlatform, a.OSVersion, a.OSArch,
		a.Version, a.VersionNum, a.Status, a.LastKeepAliveMS, a.RegisteredMS, strings.Join(a.Groups, ","), a.Node, a.GroupConfig,
		a.HiddenCount, a.LabelDeviceID, a.LabelReadMS, a.RegisteredDeviceID, a.ReportedDeviceID, a.DeviceID, a.LinkKind, a.LinkedMS,
		a.LinkedBy, a.RefusedProof, a.FirstSeenMS, a.LastSeenMS, a.GoneMS)
	return err
}

// updateSeen writes what a sync read of an agent: its fields from Wazuh,
// that it was seen now, and that it is not gone.
func updateSeen(ctx context.Context, q store.Querier, a *AgentRow) error {
	_, err := q.Exec(ctx, `UPDATE wazuh_agents SET name = ?, ip = ?, register_ip = ?, os_name = ?, os_platform = ?, os_version = ?,
		os_arch = ?, version = ?, version_num = ?, status = ?, last_keepalive_ms = ?, registered_ms = ?, agent_groups = ?, node = ?,
		group_config = ?, hidden_count = ?, last_seen_ms = ?, gone_ms = 0 WHERE connection_id = ? AND agent_id = ?`,
		a.Name, a.IP, a.RegisterIP, a.OSName, a.OSPlatform, a.OSVersion, a.OSArch, a.Version, a.VersionNum, a.Status,
		a.LastKeepAliveMS, a.RegisteredMS, strings.Join(a.Groups, ","), a.Node, a.GroupConfig, a.HiddenCount, a.LastSeenMS,
		a.ConnectionID, a.AgentID)
	return err
}

// writeLink writes an agent's link and the organization of its row.
func writeLink(ctx context.Context, q store.Querier, a *AgentRow) error {
	_, err := q.Exec(ctx, `UPDATE wazuh_agents SET device_id = ?, link_kind = ?, linked_ms = ?, linked_by = ?, refused_proof = ?,
		org_id = ? WHERE connection_id = ? AND agent_id = ?`,
		a.DeviceID, a.LinkKind, a.LinkedMS, a.LinkedBy, a.RefusedProof, nullable(a.OrgID), a.ConnectionID, a.AgentID)
	return err
}

// EnsureAgents creates the agent tables when they are missing.
func ensureAgents(ctx context.Context, db *store.DB) error {
	for _, t := range agentTables {
		if _, err := db.Exec(ctx, db.Pick(t.sqlite, t.postgres)); err != nil {
			return fmt.Errorf("wazuh: %w", err)
		}
	}
	return nil
}

// forgetConnectionRows removes what NeoDesk keeps of a connection's
// agents: called when the connection is deleted.
func forgetConnectionRows(ctx context.Context, q store.Querier, connID string) {
	for _, t := range []string{"wazuh_agents", "wazuh_link_suggestions", "wazuh_syncs"} {
		_, _ = q.Exec(ctx, `DELETE FROM `+t+` WHERE connection_id = ?`, connID)
	}
}
