package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// noIndexerForAlerts is the refusal of a switch-on without an indexer.
const noIndexerForAlerts = "Alerts are read from Wazuh's indexer: enter its address, user and password first."

func hasIndexerLogin(c *Connection) bool {
	return c.IndexerURL != "" && c.IndexerUser != "" && c.IndexerPasswordSealed != ""
}

// bumpAlertEpoch starts the import afresh: the next poll makes a new
// cursor from now (or the backfill).
func bumpAlertEpoch(ctx context.Context, q store.Querier, id string) error {
	var raw string
	if err := q.QueryRow(ctx, `SELECT alert_settings FROM wazuh_connections WHERE id = ?`, id).Scan(&raw); err != nil {
		return err
	}
	st := readAlertSettings(raw)
	st.Epoch++
	b, _ := json.Marshal(st)
	_, err := q.Exec(ctx, `UPDATE wazuh_connections SET alert_settings = ? WHERE id = ?`, string(b), id)
	return err
}

// AlertImport is a connection's alert import as the routes answer it:
// its settings and the poller's state.
type AlertImport struct {
	ConnectionID string `json:"connection_id"`
	Enabled      bool   `json:"enabled"`
	// MinLevel is the lowest level read (the connection's min_level).
	MinLevel      int `json:"min_level"`
	KeepDays      int `json:"keep_days"`
	BackfillHours int `json:"backfill_hours"`
	// State is off, no_indexer, waiting (on, no poll yet), ok, behind or
	// failing, with Reason in NeoDesk's words for the last two.
	State  string `json:"state"`
	Reason string `json:"reason"`
	// The poller: when it last ran and last succeeded, since when it reads,
	// how far behind it is, and what it counted since the switch-on.
	LastRunAt     httpx.MilliTime `json:"last_run_at"`
	LastOKAt      httpx.MilliTime `json:"last_ok_at"`
	StartedAt     httpx.MilliTime `json:"started_at"`
	ReadUpTo      httpx.MilliTime `json:"read_up_to"`
	LagSeconds    float64         `json:"lag_seconds"`
	LastError     string          `json:"last_error"`
	Requests      int             `json:"request_count"`
	Imported      int64           `json:"imported_count"`
	Collapsed     int64           `json:"collapsed_count"`
	AboutNeoDesk  int64           `json:"about_neodesk_count"`
	Skipped       int64           `json:"skipped_count"`
	Pruned        int64           `json:"pruned_count"`
	Rows          int64           `json:"row_count"`
	RequestsShare int             `json:"requests_per_poll_count"`
}

// AlertImportInput changes the import; a nil member stays.
type AlertImportInput struct {
	Enabled       *bool `json:"enabled"`
	MinLevel      *int  `json:"min_level"`
	KeepDays      *int  `json:"keep_days"`
	BackfillHours *int  `json:"backfill_hours"`
}

// AlertImportOf reads a connection's import.
func (s *Service) AlertImportOf(ctx context.Context, c *Connection) (*AlertImport, error) {
	st, err := s.alertSettings(ctx, s.o.DB, c.ID)
	if err != nil {
		return nil, err
	}
	out := &AlertImport{ConnectionID: c.ID, Enabled: c.Sync.Alerts, MinLevel: c.MinLevel, KeepDays: st.KeepDays,
		BackfillHours: st.BackfillHours, RequestsShare: alertPages(c)}
	sync, err := s.SyncStateOf(ctx, c.ID, SyncAlerts)
	if err != nil {
		return nil, err
	}
	out.LastRunAt, out.LastOKAt, out.LastError, out.Requests = httpx.MilliTime(sync.LastRunMS), httpx.MilliTime(sync.LastOKMS), sync.Error, sync.Requests
	cur, err := loadCursor(ctx, s.o.DB, c.ID)
	if err != nil {
		return nil, err
	}
	if err := s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_alerts WHERE connection_id = ?`, c.ID).Scan(&out.Rows); err != nil {
		return nil, err
	}
	switch {
	case !c.Sync.Alerts || !c.Enabled:
		out.State = "off"
	case !hasIndexerLogin(c):
		out.State, out.Reason = "no_indexer", noIndexerForAlerts
	case cur == nil || cur.Epoch != st.Epoch || sync.LastRunMS == 0:
		out.State = "waiting"
	case sync.Error != "":
		out.State, out.Reason = "failing", sync.Error
	case !sync.Complete:
		out.State, out.Reason = "behind", "The indexer has more alerts than the poller's share of the request budget reads in one poll; it catches up when they slow down."
	default:
		out.State = "ok"
	}
	if cur != nil && (cur.Epoch == st.Epoch) {
		out.StartedAt, out.ReadUpTo = httpx.MilliTime(cur.StartedMS), httpx.MilliTime(cur.Pos.TimeMS)
		out.Imported, out.Collapsed, out.AboutNeoDesk, out.Skipped, out.Pruned = cur.Imported, cur.Collapsed, cur.NeoDesk, cur.Skipped, cur.Pruned
		if out.State != "off" {
			out.LagSeconds = lagSeconds(s.o.Now().UnixMilli(), cur.CaughtUpMS, cur.StartedMS)
		}
	}
	return out, nil
}

// UpdateAlertImport changes a connection's import and answers the
// changed fields. Switching it on needs an indexer login and starts the
// poller afresh (from now, or BackfillHours back). It is refused while a
// setup works on the connection and when the row changed meanwhile.
func (s *Service) UpdateAlertImport(ctx context.Context, id string, in AlertImportInput) (*Connection, []string, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	if s.orgMissing(ctx, c) {
		return nil, nil, errOrgGone
	}
	st, err := s.alertSettings(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	var changed []string
	switchedOn := false
	if in.Enabled != nil && *in.Enabled != c.Sync.Alerts {
		if *in.Enabled && !hasIndexerLogin(c) {
			return nil, nil, invalid("enabled", noIndexerForAlerts)
		}
		c.Sync.Alerts, switchedOn = *in.Enabled, *in.Enabled
		changed = append(changed, "enabled")
	}
	if in.MinLevel != nil && *in.MinLevel != c.MinLevel {
		if *in.MinLevel < 0 || *in.MinLevel > 16 {
			return nil, nil, invalid("min_level", "The minimum level is a number from 0 to 16.")
		}
		c.MinLevel = *in.MinLevel
		changed = append(changed, "min_level")
	}
	if in.KeepDays != nil && *in.KeepDays != st.KeepDays {
		if *in.KeepDays < 1 || *in.KeepDays > MaxAlertKeepDays {
			return nil, nil, invalid("keep_days", "Imported alerts are kept from 1 to 365 days.")
		}
		st.KeepDays = *in.KeepDays
		changed = append(changed, "keep_days")
	}
	if in.BackfillHours != nil && *in.BackfillHours != st.BackfillHours {
		if *in.BackfillHours < 0 || *in.BackfillHours > MaxBackfillHours {
			return nil, nil, invalid("backfill_hours", "A switch-on reads from 0 to 24 hours back.")
		}
		st.BackfillHours = *in.BackfillHours
		changed = append(changed, "backfill_hours")
	}
	if len(changed) == 0 {
		return c, nil, nil
	}
	if switchedOn {
		st.Epoch++
	}
	raw, _ := json.Marshal(st)
	now := s.o.Now().UnixMilli()
	err = affected(s.o.DB.Exec(ctx, `UPDATE wazuh_connections SET sync_alerts = ?, min_level = ?, alert_settings = ?, updated_ms = ?,
		revision = revision + 1 WHERE id = ? AND revision = ? AND `+unclaimed(s.o.DB),
		boolInt(c.Sync.Alerts), c.MinLevel, string(raw), now, c.ID, c.Revision))
	if err != nil {
		return nil, nil, err
	}
	c.Revision++
	c.UpdatedMS = now
	return c, changed, nil
}

// AlertFilter narrows a list of imported alerts. Empty members don't
// narrow.
type AlertFilter struct {
	ConnectionID string
	DeviceID     string
	MinLevel     int
	RuleID       string
	Group        string
	// From and To bound the time of a row's last alert.
	FromMS, ToMS int64
	// AboutNeoDesk is "yes" for the alerts about NeoDesk's own events,
	// "no" for the others, "" for both.
	AboutNeoDesk string
	// Linked is "yes" for alerts of agents linked to a device, "no" for
	// the others, "" for both.
	Linked        string
	Offset, Limit int
}

// MaxAlertList is the longest page of alerts a list answers.
const MaxAlertList = 200

// AlertView is an imported alert as the routes answer it.
type AlertView struct {
	ID             int64           `json:"id"`
	ConnectionID   string          `json:"connection_id"`
	ConnectionName string          `json:"connection_name"`
	Manager        string          `json:"manager"`
	AlertID        string          `json:"alert_id"`
	Time           httpx.MilliTime `json:"time"`
	FirstAt        httpx.MilliTime `json:"first_at"`
	LastAt         httpx.MilliTime `json:"last_at"`
	Count          int64           `json:"alert_count"`
	ImportedAt     httpx.MilliTime `json:"imported_at"`
	AgentID        string          `json:"agent_id"`
	AgentName      string          `json:"agent_name"`
	DeviceID       string          `json:"device_id"`
	OrgID          string          `json:"org_id"`
	Level          int             `json:"level"`
	RuleID         string          `json:"rule_id"`
	Description    string          `json:"description"`
	Groups         []string        `json:"groups"`
	MITRE          []string        `json:"mitre_ids"`
	Data           json.RawMessage `json:"data"`
	AboutNeoDesk   bool            `json:"about_neodesk"`
	OwnEvent       bool            `json:"own_event"`
	HiddenCount    int             `json:"hidden_count"`
	Link           string          `json:"link"`
}

// AlertList is a page of imported alerts and how many match.
type AlertList struct {
	Alerts []AlertView `json:"alerts"`
	Total  int64       `json:"total_count"`
	Offset int         `json:"offset"`
	Limit  int         `json:"limit"`
}

// visibleAlerts is the condition every list holds to (W60): on a
// connection of an organization, a row of a device that is no longer in
// that organization is hidden; on a connection of the server a row
// follows its device wherever it is.
const visibleAlerts = `(c.scope = 'server' OR a.device_id = ''
	OR EXISTS (SELECT 1 FROM org_devices od WHERE od.device_id = a.device_id AND od.org_id = c.org_id))`

// Alerts lists imported alerts, newest first.
func (s *Service) Alerts(ctx context.Context, f AlertFilter) (*AlertList, error) {
	where := []string{visibleAlerts}
	var args []any
	add := func(cond string, v ...any) {
		where = append(where, cond)
		args = append(args, v...)
	}
	if f.ConnectionID != "" {
		add(`a.connection_id = ?`, f.ConnectionID)
	}
	if f.DeviceID != "" {
		add(`a.device_id = ?`, f.DeviceID)
	}
	if f.MinLevel > 0 {
		add(`a.level >= ?`, f.MinLevel)
	}
	if f.RuleID != "" {
		add(`a.rule_id = ?`, f.RuleID)
	}
	if f.Group != "" {
		add(`a.rule_groups LIKE ?`, "%,"+f.Group+",%")
	}
	if f.FromMS > 0 {
		add(`a.last_ms >= ?`, f.FromMS)
	}
	if f.ToMS > 0 {
		add(`a.first_ms <= ?`, f.ToMS)
	}
	switch f.AboutNeoDesk {
	case "yes":
		add(`a.about_neodesk = 1`)
	case "no":
		add(`a.about_neodesk = 0`)
	}
	switch f.Linked {
	case "yes":
		add(`a.device_id <> ''`)
	case "no":
		add(`a.device_id = ''`)
	}
	if !orgDevicesExist(ctx, s.o.DB) {
		where[0] = `1 = 1`
	}
	cond := strings.Join(where, " AND ")
	from := ` FROM wazuh_alerts a JOIN wazuh_connections c ON c.id = a.connection_id WHERE ` + cond
	out := &AlertList{Alerts: []AlertView{}, Offset: f.Offset, Limit: f.Limit}
	if err := s.o.DB.QueryRow(ctx, `SELECT COUNT(*)`+from, args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	cols := "a." + strings.ReplaceAll(alertColumns, ", ", ", a.")
	rows, err := s.o.DB.Query(ctx, `SELECT `+cols+`, c.name, c.dashboard_url`+from+` ORDER BY a.last_ms DESC, a.id DESC LIMIT ? OFFSET ?`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, dashboard string
		a, err := scanAlert(extraScanner{rows, []any{&name, &dashboard}})
		if err != nil {
			return nil, err
		}
		out.Alerts = append(out.Alerts, alertView(a, &Connection{Name: name, DashboardURL: dashboard}))
	}
	return out, rows.Err()
}

// extraScanner scans a row of alertColumns followed by more columns.
type extraScanner struct {
	row   scanner
	extra []any
}

func (e extraScanner) Scan(dest ...any) error { return e.row.Scan(append(dest, e.extra...)...) }

func alertView(a *AlertRow, c *Connection) AlertView {
	v := AlertView{ID: a.ID, ConnectionID: a.ConnectionID, ConnectionName: c.Name, Manager: a.Manager, AlertID: a.AlertID,
		Time: httpx.MilliTime(a.TimeMS), FirstAt: httpx.MilliTime(a.FirstMS), LastAt: httpx.MilliTime(a.LastMS), Count: a.Count,
		ImportedAt: httpx.MilliTime(a.ImportedMS), AgentID: a.AgentID, AgentName: a.AgentName, DeviceID: a.DeviceID, OrgID: a.OrgID,
		Level: a.Level, RuleID: a.RuleID, Description: a.Description, Groups: a.Groups, MITRE: a.MITRE, AboutNeoDesk: a.AboutNeoDesk,
		OwnEvent: a.OwnEvent, HiddenCount: a.Hidden, Link: dashboardLink(c, a), Data: json.RawMessage("{}")}
	if a.Data != "" && json.Valid([]byte(a.Data)) {
		v.Data = json.RawMessage(a.Data)
	}
	if !alertIDPattern.MatchString(v.AlertID) {
		v.AlertID = ""
	}
	if !wazuhName.MatchString(v.Manager) {
		v.Manager = ""
	}
	return v
}

// orgDevicesExist reports whether the signal server's org_devices table
// is there: a console started without it has no organizations.
func orgDevicesExist(ctx context.Context, db *store.DB) bool {
	var exists bool
	err := db.QueryRow(ctx, db.Pick(
		`SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'org_devices')`,
		`SELECT to_regclass('org_devices') IS NOT NULL`)).Scan(&exists)
	return err == nil && exists
}

// ---- retention

// PruneAlerts removes rows older than their connection keeps them, the
// oldest rows beyond MaxAlertRows, and keys older than AlertKeyKeep.
func (s *Service) PruneAlerts(ctx context.Context) error {
	conns, err := listConnections(ctx, s.o.DB)
	if err != nil {
		return err
	}
	now := s.o.Now()
	var errs []error
	for _, c := range conns {
		st, err := s.alertSettings(ctx, s.o.DB, c.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cutoff := now.Add(-time.Duration(st.KeepDays) * 24 * time.Hour).UnixMilli()
		res, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_alerts WHERE connection_id = ? AND last_ms < ?`, c.ID, cutoff)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		pruned, _ := res.RowsAffected()
		var rows int64
		if err := s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_alerts WHERE connection_id = ?`, c.ID).Scan(&rows); err != nil {
			errs = append(errs, err)
			continue
		}
		if over := rows - int64(maxAlertRows); over > 0 {
			res, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_alerts WHERE id IN (SELECT id FROM wazuh_alerts WHERE connection_id = ?
				ORDER BY last_ms, id LIMIT ?)`, c.ID, over)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			n, _ := res.RowsAffected()
			pruned += n
		}
		if pruned > 0 {
			_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_cursors SET pruned_count = pruned_count + ? WHERE connection_id = ?`, pruned, c.ID)
		}
	}
	if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_alert_keys WHERE time_ms < ?`, now.Add(-AlertKeyKeep).UnixMilli()); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// maxAlertRows is MaxAlertRows; tests lower it.
var maxAlertRows = MaxAlertRows

// RunAlertRetention prunes the imported alerts once an hour, on the
// instance that holds the lease wazuh-sync, until ctx ends.
func (s *Service) RunAlertRetention(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.o.SyncLease == nil || s.o.SyncLease() {
			_ = s.PruneAlerts(ctx)
		}
	}
}

// WazuhNamePattern is what Wazuh allows in a name (a group, a node), for
// the routes' filters.
var WazuhNamePattern = wazuhName
