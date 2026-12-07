package wazuh

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

const inventoryBatchSize = 100

type InventoryState struct {
	Serial            string   `json:"serial_number"`
	MACs              []string `json:"mac_addresses"`
	Hotfixes          int64    `json:"hotfix_count"`
	Services          *int64   `json:"service_count"`
	Users             *int64   `json:"user_count"`
	BrowserExtensions *int64   `json:"browser_extension_count"`
}

func normalizedMAC(s string) string {
	if len(s) > 24 {
		return ""
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return ""
	}
	return mac.String()
}

func sharesMAC(a, b []string) bool {
	for _, mac := range a {
		if slices.Contains(b, mac) {
			return true
		}
	}
	return false
}

// Inventory targets include unlinked agents for MAC suggestions. Only
// a verified live link gets the rest of the inventory or a device row.
func (s *Service) inventoryTargets(ctx context.Context, c *Connection, manager string, due int64, limit int) ([]stateTarget, error) {
	db := s.o.DB
	rows, err := db.Query(ctx, `SELECT a.agent_id, a.name, a.registered_ms, a.row_key, a.rev, COALESCE(a.org_id, ''),
		COALESCE(p.id, ''), `+deviceKey+`
		FROM wazuh_agents a JOIN wazuh_connections c ON c.id = a.connection_id
		LEFT JOIN peers p ON p.id = a.device_id AND `+peersAlive(db)+stateScope()+`
		LEFT JOIN wazuh_device_state s ON `+stateLinks+` AND s.kind = ?
		WHERE c.id = ? AND c.inventory_gen = ? AND a.gone_ms = 0 AND a.missed = 0 AND a.agent_id <> ?
		AND a.name <> '' AND a.registered_ms > 0 AND (c.scope = 'server' OR c.org_id = a.org_id)
		AND (CASE WHEN p.id IS NULL THEN a.inventory_attempt_ms ELSE COALESCE(s.attempt_ms, 0) END) <= ?
		ORDER BY CASE WHEN p.id IS NULL THEN a.inventory_attempt_ms ELSE COALESCE(s.attempt_ms, 0) END, a.agent_id LIMIT ?`,
		SyncInventory, c.ID, c.InventoryGen, manager, due, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stateTarget
	for rows.Next() {
		var t stateTarget
		if err := rows.Scan(&t.agentID, &t.name, &t.registeredMS, &t.rowKey, &t.rev, &t.device.OrgID, &t.device.ID, &t.device.Key); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) writeInventoryMACs(ctx context.Context, run *syncRun, targets []stateTarget, found map[string]InventoryState, now int64) error {
	return s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		if err := run.guard(ctx, tx); err != nil {
			return err
		}
		for _, t := range targets {
			v, ok := found[t.agentID]
			macs, _ := json.Marshal(v.MACs)
			_, err := tx.Exec(ctx, `UPDATE wazuh_agents SET inventory_attempt_ms = ?,
				inventory_macs = CASE WHEN ? = 1 THEN ? ELSE inventory_macs END
				WHERE connection_id = ? AND agent_id = ? AND row_key = ? AND rev = ? AND gone_ms = 0 AND missed = 0`,
				now, boolInt(ok), string(macs), run.connID, t.agentID, t.rowKey, t.rev)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) syncInventoryState(ctx context.Context, c *Connection, limit int) (*SyncResult, error) {
	return s.runDeviceState(ctx, c, SyncInventory, func(ctx context.Context, cl Client, run *syncRun, started time.Time, res *SyncResult) error {
		size, err := s.statePageSize(ctx, run, inventoryBatchSize)
		if err != nil {
			return err
		}
		res.PageSize = size
		targets, err := s.inventoryTargets(ctx, c, cl.ManagerAgent(), started.Add(-stateEvery).UnixMilli(), size*limit)
		if err != nil {
			return err
		}
		version := s.stateVersion(ctx, c, cl)
		var failed error
		for i := 0; i < len(targets); i += size {
			batch := targets[i:min(i+size, len(targets))]
			agents := make([]stateAgent, 0, len(batch))
			var linked []stateTarget
			for _, t := range batch {
				agents = append(agents, stateAgent{ID: t.agentID, Name: t.name, Linked: t.device.ID != ""})
				if t.device.ID != "" {
					linked = append(linked, t)
				}
			}
			found, readErr := cl.InventorySummary(ctx, version, agents)
			if readErr != nil {
				failed = readErr
				res.PageSize = min(res.PageSize, smallerStatePage(size, readErr))
			}
			if err := s.writeInventoryMACs(ctx, run, batch, found, started.UnixMilli()); err != nil {
				return err
			}
			observations := make(map[string]stateObservation, len(linked))
			for _, t := range linked {
				if value, ok := found[t.agentID]; ok {
					observations[t.agentID] = stateObservation{value: value}
				}
			}
			n, err := s.writeState(ctx, c, run, linked, observations, started.UnixMilli(), true)
			if err != nil {
				return err
			}
			res.Agents += n
		}
		return failed
	})
}

func (s *Service) readInventoryState(ctx context.Context, c *Connection, a *AgentRow, out *DeviceState, unavailable string) error {
	out.InventoryState = unavailable
	if unavailable != "" {
		return nil
	}
	out.InventoryState = "awaiting_sync"
	raw, observed, err := s.statePayload(ctx, c, a, SyncInventory)
	if err != nil {
		return err
	}
	if observed == 0 {
		st, err := s.SyncStateOf(ctx, c.ID, SyncInventory)
		if err == nil && st.Error == errStateIndexMissing.Error() {
			out.InventoryState = "index_missing"
		}
		return err
	}
	if err := json.Unmarshal([]byte(raw), &out.Inventory); err != nil {
		return err
	}
	out.InventoryAt, out.InventoryState = httpx.MilliTime(observed), "available"
	return nil
}

// The existing local inventory reports MACs under network_interfaces.
// They can boost another suggestion signal but do not identify a device.
func (s *Service) readDeviceMACs(ctx context.Context, c *Connection, devices map[string]device) {
	cond, args := scopeCondition(c)
	rows, err := s.o.DB.Query(ctx, `SELECT p.id, CAST(i.hardware AS TEXT) FROM device_inventory i
		JOIN peers p ON p.id = i.device_id WHERE length(CAST(i.hardware AS TEXT)) <= 65536 AND `+peersAlive(s.o.DB)+cond, args...)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, raw string
		if rows.Scan(&id, &raw) != nil {
			return
		}
		d, ok := devices[id]
		if !ok {
			continue
		}
		var payload struct {
			Interfaces []struct {
				MAC string `json:"mac"`
			} `json:"network_interfaces"`
		}
		if strings.HasPrefix(raw, `"`) && json.Unmarshal([]byte(raw), &raw) != nil {
			continue
		}
		if json.Unmarshal([]byte(raw), &payload) != nil {
			continue
		}
		for _, nic := range payload.Interfaces {
			if mac := normalizedMAC(nic.MAC); mac != "" && !slices.Contains(d.MACs, mac) {
				d.MACs = append(d.MACs, mac)
			}
			if len(d.MACs) == 64 {
				break
			}
		}
		devices[id] = d
	}
}
