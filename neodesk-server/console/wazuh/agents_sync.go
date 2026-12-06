package wazuh

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// How the agent sync runs (B2).
const (
	// AgentSyncEvery is how often each connection with sync_agents on is
	// read.
	AgentSyncEvery = 5 * time.Minute
	// AgentGrace is how long an agent Wazuh stopped listing is kept,
	// marked gone, with its link and its rejected suggestions: an agent
	// that is back within it keeps them.
	AgentGrace = 7 * 24 * time.Hour
	// LabelRecheck is how often the labels of a connected agent are read
	// again when nothing about it changed.
	LabelRecheck = 24 * time.Hour
	// agentSyncDeadline bounds one sync; agentSyncClaim is how long its
	// claim lasts.
	agentSyncDeadline = 4 * time.Minute
	agentSyncClaim    = 5 * time.Minute
	// maxAgentPages bounds a listing whose total keeps growing.
	maxAgentPages = 400
	// SyncAgents is the kind of the agent sync in wazuh_syncs.
	SyncAgents = "agents"
)

// LabelDeviceID is the agent label that names the NeoDesk device an
// agent runs on; NeoDesk's rollout writes it (C1).
const LabelDeviceID = "neodesk.device_id"

// What values from Wazuh must look like before they are stored or shown
// (W36). The rest is stored empty and counted.
var (
	agentNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	osNamePattern     = regexp.MustCompile(`^[A-Za-z0-9 ._()/+,-]{1,100}$`)
	osPlatformPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	osVersionPattern  = regexp.MustCompile(`^[A-Za-z0-9 ._()+-]{1,64}$`)
	osArchPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,16}$`)
	agentVersion      = regexp.MustCompile(`^(?:Wazuh )?v?([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$`)
	groupConfigValues = map[string]bool{"synced": true, "not synced": true}
	// DeviceIDPattern is what a NeoDesk device id looks like.
	DeviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// cleanAgent turns what Wazuh said about an agent into a row: each value
// that fails its pattern is left empty and counted. ok is false for an
// agent whose id is not one Wazuh gives: it can't be stored at all.
func cleanAgent(a Agent) (row AgentRow, ok bool) {
	if !agentIDPattern.MatchString(a.ID) {
		return row, false
	}
	row.AgentID = a.ID
	keep := func(dst *string, v string, ok bool) {
		if v == "" {
			return
		}
		if ok {
			*dst = v
		} else {
			row.HiddenCount++
		}
	}
	keep(&row.Name, a.Name, agentNamePattern.MatchString(a.Name))
	for _, addr := range []struct {
		dst *string
		raw string
	}{{&row.IP, a.IP}, {&row.RegisterIP, a.RegisterIP}} {
		if clean, ok := cleanAddress(addr.raw); ok {
			*addr.dst = clean
		} else {
			row.HiddenCount++
		}
	}
	keep(&row.OSName, a.OS.Name, osNamePattern.MatchString(a.OS.Name))
	keep(&row.OSPlatform, a.OS.Platform, osPlatformPattern.MatchString(a.OS.Platform))
	keep(&row.OSVersion, a.OS.Version, osVersionPattern.MatchString(a.OS.Version))
	keep(&row.OSArch, a.OS.Arch, osArchPattern.MatchString(a.OS.Arch))
	if a.Version != "" {
		if v, ok := ParseVersion(a.Version); ok && agentVersion.MatchString(a.Version) {
			row.Version, row.VersionNum = v.String(), versionNum(v)
		} else {
			row.HiddenCount++
		}
	}
	keep(&row.Status, a.Status, agentStates[a.Status])
	keep(&row.Node, a.Node, wazuhName.MatchString(a.Node))
	keep(&row.GroupConfig, a.GroupConfig, groupConfigValues[a.GroupConfig])
	row.Groups = []string{}
	for _, g := range a.Groups {
		if wazuhName.MatchString(g) && len(row.Groups) < 64 {
			row.Groups = append(row.Groups, g)
		} else {
			row.HiddenCount++
		}
	}
	var hidden bool
	row.LastKeepAliveMS, hidden = wazuhTime(a.LastKeepAlive)
	if hidden {
		row.HiddenCount++
	}
	row.RegisteredMS, hidden = wazuhTime(a.DateAdd)
	if hidden {
		row.HiddenCount++
	}
	return row, true
}

// cleanAddress takes "any", an address or a network, and drops the zone.
func cleanAddress(s string) (string, bool) {
	if s == "" || s == "any" {
		return s, true
	}
	if len(s) > 64 {
		return "", false
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.String(), true
	}
	return "", false
}

// wazuhTime reads Wazuh's times. A time in the year 9999 (the manager's
// own agent never misses a keepalive) is 0, like no time; hidden is true
// for a value that can't be read.
func wazuhTime(s string) (ms int64, hidden bool) {
	if s == "" {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || len(s) > 40 {
		return 0, true
	}
	if t.Year() >= 9999 || t.Year() < 2000 {
		return 0, false
	}
	return t.UnixMilli(), false
}

// versionNum makes a version comparable in SQL.
func versionNum(v Version) int64 {
	return int64(v.Major)*1_000_000 + int64(v.Minor)*1_000 + int64(v.Patch)
}

// SyncResult is what one agent sync did.
type SyncResult struct {
	ConnectionID string `json:"connection_id"`
	// Complete is true when the whole list was read: only then are
	// agents Wazuh no longer lists marked gone.
	Complete bool `json:"complete"`
	// Agents is how many agents were read, Total how many Wazuh said it
	// has.
	Agents int `json:"agent_count"`
	Total  int `json:"total_count"`
	// New, Gone and Removed count agents seen for the first time, marked
	// gone, and removed after their grace period.
	New     int `json:"new_count"`
	Gone    int `json:"gone_count"`
	Removed int `json:"removed_count"`
	// LabelsRead is how many agents' labels were read, LabelsLeft how
	// many still wait for the next sync because of the budget.
	LabelsRead int `json:"labels_read_count"`
	LabelsLeft int `json:"labels_left_count"`
	// Linked and Unlinked count links the sync made and removed;
	// Suggested the open suggestions it added.
	Linked    int `json:"linked_count"`
	Unlinked  int `json:"unlinked_count"`
	Suggested int `json:"suggested_count"`
	// Hidden counts values Wazuh sent that failed their pattern and were
	// left out.
	Hidden int `json:"hidden_count"`
	// Requests is what the sync sent to Wazuh.
	Requests   int    `json:"request_count"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error"`
}

// ErrSyncOff is a sync asked of a connection that is switched off, has
// sync_agents off, or whose organization is missing.
var ErrSyncOff = errors.New("wazuh: the agent sync is off for this connection")

// ErrSyncRunning is a sync asked while one of the same kind runs.
var ErrSyncRunning = errors.New("wazuh: a sync of this connection is running")

// SyncAgentsNow runs the agent sync of one connection unless one is
// running already (ErrSyncRunning), and stores its outcome.
func (s *Service) SyncAgentsNow(ctx context.Context, connID string) (*SyncResult, error) {
	c, err := loadConnection(ctx, s.o.DB, connID)
	if err != nil {
		return nil, err
	}
	if !c.Enabled || !c.Sync.Agents {
		return nil, ErrSyncOff
	}
	if s.orgMissing(ctx, c) {
		return nil, errOrgGone
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	if !s.claimSync(ctx, connID, SyncAgents, token) {
		return nil, ErrSyncRunning
	}
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentSyncDeadline)
	defer cancel()
	defer s.releaseSync(work, connID, SyncAgents, token)
	started := s.o.Now()
	res := s.syncAgents(work, c)
	res.DurationMS = s.o.Now().Sub(started).Milliseconds()
	s.storeSync(work, c.ID, SyncAgents, started, res)
	s.metrics.agentSync(c.ID, res.Error == "", float64(res.DurationMS)/1000, s.o.Now())
	return res, nil
}

// counting is a Client that counts the requests its caller sent.
type counting struct {
	Client
	n int
}

func (c *counting) Agents(ctx context.Context, q AgentQuery) (*AgentPage, error) {
	c.n++
	return c.Client.Agents(ctx, q)
}

func (c *counting) AgentLabels(ctx context.Context, id string) (map[string]string, error) {
	c.n++
	return c.Client.AgentLabels(ctx, id)
}

// syncAgents reads the agents, writes them, reads due labels within the
// budget, and then links and suggests from what is stored.
func (s *Service) syncAgents(ctx context.Context, c *Connection) *SyncResult {
	res := &SyncResult{ConnectionID: c.ID}
	base, err := s.clientFor(c)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	cl := &counting{Client: base}
	defer func() { res.Requests = cl.n }()

	seen, complete, err := listAgents(ctx, cl, res)
	if err != nil {
		res.Error = err.Error()
	}
	res.Complete = complete && err == nil
	now := s.o.Now().UnixMilli()
	if err := s.writeAgents(ctx, c, seen, res.Complete, now, res); err != nil {
		res.Error = err.Error()
		return res
	}
	if err := s.readLabels(ctx, c, cl, now, res); err != nil && res.Error == "" {
		res.Error = err.Error()
	}
	if err := s.relink(ctx, c, now, res); err != nil && res.Error == "" {
		res.Error = err.Error()
	}
	return res
}

// listAgents pages through the agents. Wazuh's total can change between
// pages (an agent added or removed meanwhile shifts the pages), so the
// list counts as complete only when no page failed or came back in part,
// every page said the same total, as many distinct agents were read as
// that total, and the manager's own agent is among them: a role narrowed
// to some agents answers with fewer items instead of refusing.
func listAgents(ctx context.Context, cl Client, res *SyncResult) (map[string]Agent, bool, error) {
	seen := map[string]Agent{}
	complete, total, offset := true, -1, 0
	for page := 0; ; page++ {
		if page >= maxAgentPages {
			return seen, false, nil
		}
		p, err := cl.Agents(ctx, AgentQuery{Offset: offset, Limit: MaxAgentPage})
		if err != nil {
			return seen, false, err
		}
		if p.Partial || len(p.Failed) > 0 {
			complete = false
		}
		if total >= 0 && p.Total != total {
			complete = false
		}
		total = p.Total
		for _, a := range p.Agents {
			if _, dup := seen[a.ID]; dup {
				complete = false
			}
			seen[a.ID] = a
		}
		offset += len(p.Agents)
		if len(p.Agents) == 0 || offset >= p.Total {
			break
		}
	}
	res.Total = max(total, 0)
	res.Agents = len(seen)
	if len(seen) != res.Total {
		complete = false
	}
	if m := cl.ManagerAgent(); m != "" {
		if _, ok := seen[m]; !ok {
			complete = false
		}
	}
	return seen, complete, nil
}

// writeAgents stores the agents read. After a complete read it marks the
// ones Wazuh no longer lists as gone and removes those gone longer than
// AgentGrace.
func (s *Service) writeAgents(ctx context.Context, c *Connection, seen map[string]Agent, complete bool, now int64, res *SyncResult) error {
	db := s.o.DB
	known, err := loadAgents(ctx, db, `connection_id = ?`, c.ID)
	if err != nil {
		return err
	}
	byID := make(map[string]*AgentRow, len(known))
	for _, a := range known {
		byID[a.AgentID] = a
	}
	for _, a := range seen {
		row, ok := cleanAgent(a)
		if !ok {
			res.Hidden++
			continue
		}
		res.Hidden += row.HiddenCount
		row.ConnectionID, row.LastSeenMS = c.ID, now
		if old := byID[row.AgentID]; old != nil {
			if err := updateSeen(ctx, db, &row); err != nil {
				return err
			}
			// Phase 5 names agents <host>-<device id>: a renamed agent may
			// carry another label, so it is read again
			if old.Name != row.Name {
				if _, err := db.Exec(ctx, `UPDATE wazuh_agents SET label_read_ms = 0 WHERE connection_id = ? AND agent_id = ?`, c.ID, row.AgentID); err != nil {
					return err
				}
			}
			continue
		}
		row.FirstSeenMS = now
		if c.Scope == ScopeOrganization {
			row.OrgID = c.OrgID
		}
		if err := insertAgent(ctx, db, &row); err != nil {
			return err
		}
		res.New++
	}
	if !complete {
		return nil
	}
	for _, a := range known {
		if _, ok := seen[a.AgentID]; ok {
			continue
		}
		if a.GoneMS == 0 {
			if _, err := db.Exec(ctx, `UPDATE wazuh_agents SET gone_ms = ? WHERE connection_id = ? AND agent_id = ? AND gone_ms = 0`,
				now, c.ID, a.AgentID); err != nil {
				return err
			}
			res.Gone++
			continue
		}
		if now-a.GoneMS >= AgentGrace.Milliseconds() {
			if err := removeAgent(ctx, db, c.ID, a.AgentID); err != nil {
				return err
			}
			res.Removed++
		}
	}
	return nil
}

func removeAgent(ctx context.Context, db *store.DB, connID, agentID string) error {
	if _, err := db.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ?`, connID, agentID); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `DELETE FROM wazuh_agents WHERE connection_id = ? AND agent_id = ?`, connID, agentID)
	return err
}

// labelCap is how many label reads one sync may send: half of what the
// connection's budget allows between two syncs, the other half staying
// free for the rest of NeoDesk's requests.
func labelCap(c *Connection) int {
	n := c.Budget * int(AgentSyncEvery/time.Minute) / 2
	return max(n, 1)
}

// readLabels reads the labels of the connected agents that are due: never
// read, read before their name changed, or read longer ago than
// LabelRecheck. Wazuh answers only for connected agents, so an agent that
// is not keeps the label last read. At most labelCap reads, oldest first.
func (s *Service) readLabels(ctx context.Context, c *Connection, cl Client, now int64, res *SyncResult) error {
	due, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 AND status = 'active' AND agent_id <> ?
		AND (label_read_ms = 0 OR label_read_ms < ?) ORDER BY label_read_ms, agent_id`,
		c.ID, cl.ManagerAgent(), now-LabelRecheck.Milliseconds())
	if err != nil {
		return err
	}
	limit := labelCap(c)
	for i, a := range due {
		if i >= limit {
			res.LabelsLeft = len(due) - i
			break
		}
		labels, err := cl.AgentLabels(ctx, a.AgentID)
		if errors.Is(err, ErrAgentNotActive) {
			continue
		}
		if err != nil {
			res.LabelsLeft = len(due) - i
			return err
		}
		id := strings.TrimSpace(labels[LabelDeviceID])
		if id != "" && !DeviceIDPattern.MatchString(id) {
			id = ""
			res.Hidden++
		}
		if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_agents SET label_device_id = ?, label_read_ms = ? WHERE connection_id = ? AND agent_id = ?`,
			id, now, c.ID, a.AgentID); err != nil {
			return err
		}
		res.LabelsRead++
	}
	return nil
}

// ---- the record of each sync

// SyncState is what wazuh_syncs holds of one kind of sync.
type SyncState struct {
	LastRunMS  int64
	LastOKMS   int64
	DurationMS int64
	Requests   int
	Complete   bool
	Hidden     int
	Error      string
	Running    bool
}

func (s *Service) ensureSyncRow(ctx context.Context, connID, kind string) {
	_, _ = s.o.DB.Exec(ctx, `INSERT INTO wazuh_syncs (connection_id, kind) VALUES (?, ?) ON CONFLICT DO NOTHING`, connID, kind)
}

func (s *Service) claimSync(ctx context.Context, connID, kind, token string) bool {
	s.ensureSyncRow(ctx, connID, kind)
	db := s.o.DB
	err := affected(db.Exec(ctx, `UPDATE wazuh_syncs SET claim_token = ?, claim_until_ms = `+dbNow(db)+` + ?
		WHERE connection_id = ? AND kind = ? AND (claim_token = '' OR claim_until_ms < `+dbNow(db)+`)`,
		token, agentSyncClaim.Milliseconds(), connID, kind))
	return err == nil
}

func (s *Service) releaseSync(ctx context.Context, connID, kind, token string) {
	_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_syncs SET claim_token = '', claim_until_ms = 0 WHERE connection_id = ? AND kind = ? AND claim_token = ?`,
		connID, kind, token)
}

func (s *Service) storeSync(ctx context.Context, connID, kind string, started time.Time, res *SyncResult) {
	okMS := "last_ok_ms"
	if res.Error == "" {
		okMS = "?"
	}
	args := []any{started.UnixMilli(), res.DurationMS, res.Requests, boolInt(res.Complete), res.Hidden, clip(res.Error, 500)}
	if res.Error == "" {
		args = append([]any{s.o.Now().UnixMilli()}, args...)
	}
	_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_syncs SET last_ok_ms = `+okMS+`, last_run_ms = ?, duration_ms = ?, requests = ?, complete = ?,
		hidden_count = ?, error = ? WHERE connection_id = ? AND kind = ?`, append(args, connID, kind)...)
}

// SyncStateOf reads the record of a connection's sync of a kind; the
// zero state before the first.
func (s *Service) SyncStateOf(ctx context.Context, connID, kind string) (SyncState, error) {
	var st SyncState
	var complete int
	var token string
	var until int64
	err := s.o.DB.QueryRow(ctx, `SELECT last_run_ms, last_ok_ms, duration_ms, requests, complete, hidden_count, error, claim_token,
		claim_until_ms FROM wazuh_syncs WHERE connection_id = ? AND kind = ?`, connID, kind).Scan(&st.LastRunMS, &st.LastOKMS,
		&st.DurationMS, &st.Requests, &complete, &st.Hidden, &st.Error, &token, &until)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return st, nil
		}
		return st, err
	}
	st.Complete = complete != 0
	st.Running = token != "" && until > s.o.Now().UnixMilli()
	return st, nil
}

// RunAgentSync runs the agent sync of every connection that is due, every
// minute, on the instance that holds the lease wazuh-sync, until ctx
// ends.
func (s *Service) RunAgentSync(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if s.o.SyncLease == nil || s.o.SyncLease() {
			s.SyncDue(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SyncDue runs the agent sync of each connection whose last run is
// AgentSyncEvery or longer ago.
func (s *Service) SyncDue(ctx context.Context) {
	conns, err := listConnections(ctx, s.o.DB)
	if err != nil {
		return
	}
	now := s.o.Now().UnixMilli()
	for _, c := range conns {
		if ctx.Err() != nil {
			return
		}
		if !c.Enabled || !c.Sync.Agents {
			continue
		}
		st, err := s.SyncStateOf(ctx, c.ID, SyncAgents)
		if err != nil || now-st.LastRunMS < AgentSyncEvery.Milliseconds() {
			continue
		}
		_, _ = s.SyncAgentsNow(ctx, c.ID)
	}
}

// agentGauges counts the agents, links and open suggestions of every
// connection for the metrics, in three grouped queries. A connection
// whose rows can't be read has none.
func (s *Service) agentGauges() *agentGauges {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := &agentGauges{agents: map[[2]string]float64{}, links: map[[2]string]float64{}, suggestions: map[string]float64{}}
	read := func(query string, fn func(conn, label string, n float64)) {
		rows, err := s.o.DB.Query(ctx, query)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var conn, label string
			var n int64
			if rows.Scan(&conn, &label, &n) == nil {
				fn(conn, label, float64(n))
			}
		}
	}
	read(`SELECT connection_id, CASE WHEN gone_ms <> 0 THEN 'gone' WHEN status = '' THEN 'unknown' ELSE status END, COUNT(*)
		FROM wazuh_agents GROUP BY 1, 2`, func(conn, st string, n float64) { g.agents[[2]string{conn, st}] = n })
	read(`SELECT connection_id, link_kind, COUNT(*) FROM wazuh_agents WHERE gone_ms = 0 AND device_id <> '' GROUP BY 1, 2`,
		func(conn, kind string, n float64) { g.links[[2]string{conn, kind}] = n })
	read(`SELECT connection_id, 'open', COUNT(*) FROM wazuh_link_suggestions WHERE state = 'open' GROUP BY 1`,
		func(conn, _ string, n float64) { g.suggestions[conn] = n })
	return g
}
