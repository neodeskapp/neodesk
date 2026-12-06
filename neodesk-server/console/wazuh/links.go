package wazuh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// How agents are linked to devices (B2, design rule 7).
//
// A connection sees the devices of its scope: a connection of the server
// every device that is not deleted, a connection of an organization the
// devices of that organization (org_devices). It never links to, or
// suggests, a device outside it; host names repeat across organizations.
//
// The sync applies three proofs by itself, strongest first: the device
// reports the agent as its own (reported_device_id, written by part C3),
// NeoDesk registered the agent for the device (registered_device_id, C1),
// or the agent carries the label neodesk.device_id. A proof naming a
// device the connection can't see, or one that isn't there, links
// nothing. When several live agents prove the same device, the stronger
// proof wins, then the connected agent; agents still equal link nothing
// until one of them is gone. A proof beats a person's link to the same
// device; a person who unlinks a proven link refuses that proof
// (refused_proof), and the sync doesn't apply it again while it stays
// the same. A link survives a new registration of the agent (a new id)
// only when the new agent proves it.
//
// Without a proof the sync suggests devices of the same host name, never
// linking by itself: the agent's name equals the device's host name
// (HostNameScore) or its first label (ShortNameScore), or has the form
// <host name>-<device id> NeoDesk gives the agents it registers
// (NeoDeskNameScore); an address in common adds AddressScore. A person
// confirms or rejects each; a rejected suggestion stays rejected while
// the agent exists. A device that has a live linked agent is suggested
// for no other.

// Scores of a suggestion.
const (
	NeoDeskNameScore = 60
	HostNameScore    = 50
	ShortNameScore   = 40
	AddressScore     = 30
)

// Reasons of a suggestion, in its reasons column and answers.
const (
	ReasonNeoDeskName = "neodesk_name"
	ReasonHostName    = "host_name"
	ReasonShortName   = "short_name"
	ReasonAddress     = "address"
)

// device is a device a connection may link to.
type device struct {
	ID    string
	Host  string
	Addr  string
	OrgID string
}

// peersAlive is the condition of a device that is not deleted and not a
// quick support session's temporary device.
func peersAlive(db *store.DB) string {
	return db.Pick(`COALESCE(p.soft_deleted, 0) = 0`, `NOT p.soft_deleted`) +
		` AND COALESCE(p.device_type, '') <> 'quick_support'`
}

// deviceOrg is a device's organization as everything else in the
// console reads it: the first of org_devices.
const deviceOrg = `COALESCE((SELECT MIN(od.org_id) FROM org_devices od WHERE od.device_id = p.id), '')`

// scopeCondition limits peers p to what a connection sees.
func scopeCondition(c *Connection) (string, []any) {
	if c.Scope == ScopeOrganization {
		return ` AND EXISTS (SELECT 1 FROM org_devices od2 WHERE od2.device_id = p.id AND od2.org_id = ?)`, []any{c.OrgID}
	}
	return "", nil
}

// visibleDevices reads the devices a connection sees, by id. An error
// (a console without the signal server's tables) means nothing is
// changed, never that every device is gone.
func (s *Service) visibleDevices(ctx context.Context, c *Connection) (map[string]device, error) {
	cond, args := scopeCondition(c)
	rows, err := s.o.DB.Query(ctx, `SELECT p.id, COALESCE(p.hostname, ''), COALESCE(p.ip, ''), `+deviceOrg+`
		FROM peers p WHERE `+peersAlive(s.o.DB)+cond, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]device{}
	for rows.Next() {
		var d device
		var addr string
		if err := rows.Scan(&d.ID, &d.Host, &addr, &d.OrgID); err != nil {
			return nil, err
		}
		d.Addr = normalAddr(addr)
		if c.Scope == ScopeOrganization {
			d.OrgID = c.OrgID
		}
		out[d.ID] = d
	}
	return out, rows.Err()
}

// normalAddr is the address of "host:port", "[v6]:port" or a plain
// address; "" for anything else.
func normalAddr(s string) string {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// usefulAddr reports whether an agent's address can be compared: not
// "any", no network, no loopback or unspecified address.
func usefulAddr(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsLoopback() || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}

// proof is the strongest proof an agent carries: its kind and device.
func proofOf(a *AgentRow) (kind, deviceID string) {
	switch {
	case a.ReportedDeviceID != "":
		return LinkReported, a.ReportedDeviceID
	case a.RegisteredDeviceID != "":
		return LinkRegistered, a.RegisteredDeviceID
	case a.LabelDeviceID != "":
		return LinkLabel, a.LabelDeviceID
	}
	return "", ""
}

func proofKey(kind, deviceID string) string {
	if kind == "" {
		return ""
	}
	return kind + ":" + deviceID
}

func proofRank(kind string) int {
	switch kind {
	case LinkReported:
		return 3
	case LinkRegistered:
		return 2
	case LinkLabel:
		return 1
	}
	return 0
}

// relink works out every live agent's link from what is stored and
// writes the ones that changed, then the suggestions.
func (s *Service) relink(ctx context.Context, c *Connection, now int64, res *SyncResult) error {
	devices, err := s.visibleDevices(ctx, c)
	if err != nil {
		return err
	}
	agents, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 ORDER BY agent_id`, c.ID)
	if err != nil {
		return err
	}
	// The proofs, by device
	type claim struct {
		a    *AgentRow
		kind string
	}
	claims := map[string][]claim{}
	for _, a := range agents {
		kind, id := proofOf(a)
		if kind == "" || proofKey(kind, id) == a.RefusedProof {
			continue
		}
		if _, ok := devices[id]; !ok {
			continue
		}
		claims[id] = append(claims[id], claim{a, kind})
	}
	winner := map[string]string{} // agent id -> link kind
	taken := map[string]bool{}    // devices a proof holds
	for id, cs := range claims {
		sort.SliceStable(cs, func(i, j int) bool {
			if r1, r2 := proofRank(cs[i].kind), proofRank(cs[j].kind); r1 != r2 {
				return r1 > r2
			}
			return cs[i].a.Status == "active" && cs[j].a.Status != "active"
		})
		if len(cs) > 1 && proofRank(cs[0].kind) == proofRank(cs[1].kind) && (cs[0].a.Status == "active") == (cs[1].a.Status == "active") {
			continue
		}
		winner[cs[0].a.AgentID] = cs[0].kind
		taken[id] = true
	}
	linked := map[string]bool{}
	for _, a := range agents {
		next := *a
		_, id := proofOf(a)
		switch {
		case winner[a.AgentID] != "":
			next.DeviceID, next.LinkKind = id, winner[a.AgentID]
			next.LinkedBy = ""
		case (a.LinkKind == LinkConfirmed || a.LinkKind == LinkManual) && !taken[a.DeviceID] && devices[a.DeviceID].ID != "":
			// a person's link stays while its device is there
		default:
			next.DeviceID, next.LinkKind, next.LinkedBy = "", "", ""
		}
		if next.DeviceID != a.DeviceID || next.LinkKind != a.LinkKind {
			next.LinkedMS = now
			if next.DeviceID == "" {
				next.LinkedMS = 0
				res.Unlinked++
			} else {
				res.Linked++
			}
		}
		next.OrgID = rowOrg(c, devices, next.DeviceID)
		if next.DeviceID != "" {
			linked[next.DeviceID] = true
		}
		if next.DeviceID != a.DeviceID || next.LinkKind != a.LinkKind || next.OrgID != a.OrgID || next.LinkedMS != a.LinkedMS {
			if err := writeLink(ctx, s.o.DB, &next); err != nil {
				return err
			}
		}
		*a = next
	}
	return s.suggest(ctx, c, agents, devices, linked, now, res)
}

// rowOrg is the organization written into an agent's row: the
// connection's, or for a connection of the server the linked device's.
func rowOrg(c *Connection, devices map[string]device, deviceID string) string {
	if c.Scope == ScopeOrganization {
		return c.OrgID
	}
	if deviceID == "" {
		return ""
	}
	return devices[deviceID].OrgID
}

// candidate is a suggested device and why.
type candidate struct {
	deviceID string
	score    int
	reasons  []string
}

// candidatesFor scores the devices that may be an agent's.
func candidatesFor(a *AgentRow, byHost, byShort map[string][]device, linked map[string]bool) []candidate {
	name := strings.ToLower(a.Name)
	if name == "" {
		return nil
	}
	scores := map[string]*candidate{}
	add := func(d device, score int, reason string) {
		if linked[d.ID] {
			return
		}
		cand := scores[d.ID]
		if cand == nil {
			cand = &candidate{deviceID: d.ID}
			scores[d.ID] = cand
		}
		if score > cand.score {
			cand.score, cand.reasons = score, []string{reason}
		}
	}
	for _, d := range byHost[name] {
		add(d, HostNameScore, ReasonHostName)
	}
	for _, d := range byShort[shortName(name)] {
		add(d, ShortNameScore, ReasonShortName)
	}
	// <host name>-<device id>, as NeoDesk names the agents it registers
	if i := strings.LastIndex(name, "-"); i > 0 {
		for _, d := range byHost[name[:i]] {
			if strings.EqualFold(d.ID, name[i+1:]) {
				add(d, NeoDeskNameScore, ReasonNeoDeskName)
			}
		}
	}
	addr := usefulAddr(a.IP)
	out := make([]candidate, 0, len(scores))
	for id, cand := range scores {
		if addr != "" {
			for _, d := range append(byHost[name], byShort[shortName(name)]...) {
				if d.ID == id && d.Addr == addr {
					cand.score += AddressScore
					cand.reasons = append(cand.reasons, ReasonAddress)
					break
				}
			}
		}
		out = append(out, *cand)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		return out[i].deviceID < out[j].deviceID
	})
	return out
}

func shortName(s string) string {
	if i := strings.IndexByte(s, '.'); i > 0 {
		return s[:i]
	}
	return s
}

// suggest writes the open suggestions of the connection's live, unlinked
// agents and removes the open ones that no longer hold. Rejected ones
// stay.
func (s *Service) suggest(ctx context.Context, c *Connection, agents []*AgentRow, devices map[string]device, linked map[string]bool, now int64, res *SyncResult) error {
	byHost, byShort := map[string][]device{}, map[string][]device{}
	for _, d := range devices {
		h := strings.ToLower(strings.TrimSpace(d.Host))
		if h == "" {
			continue
		}
		byHost[h] = append(byHost[h], d)
		if sh := shortName(h); sh != h {
			byShort[sh] = append(byShort[sh], d)
		} else {
			byShort[h] = append(byShort[h], d)
		}
	}
	type key struct{ agent, device string }
	existing := map[key]string{}
	rows, err := s.o.DB.Query(ctx, `SELECT agent_id, device_id, state FROM wazuh_link_suggestions WHERE connection_id = ?`, c.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var state string
		if err := rows.Scan(&k.agent, &k.device, &state); err != nil {
			rows.Close()
			return err
		}
		existing[k] = state
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	want := map[key]bool{}
	for _, a := range agents {
		if a.DeviceID != "" {
			continue
		}
		for _, cand := range candidatesFor(a, byHost, byShort, linked) {
			k := key{a.AgentID, cand.deviceID}
			want[k] = true
			org := devices[cand.deviceID].OrgID
			switch existing[k] {
			case "rejected":
				continue
			case "open":
				if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_link_suggestions SET score = ?, reasons = ?, org_id = ?, updated_ms = ?
					WHERE connection_id = ? AND agent_id = ? AND device_id = ? AND state = 'open'`,
					cand.score, strings.Join(cand.reasons, ","), nullable(org), now, c.ID, a.AgentID, cand.deviceID); err != nil {
					return err
				}
			default:
				if _, err := s.o.DB.Exec(ctx, `INSERT INTO wazuh_link_suggestions (connection_id, agent_id, device_id, org_id, score,
					reasons, state, created_ms, updated_ms) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
					c.ID, a.AgentID, cand.deviceID, nullable(org), cand.score, strings.Join(cand.reasons, ","), now, now); err != nil {
					return err
				}
				res.Suggested++
			}
		}
	}
	for k, state := range existing {
		if state == "open" && !want[k] {
			if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND device_id = ? AND state = 'open'`,
				c.ID, k.agent, k.device); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- what people do

// Errors of the link actions.
var (
	// ErrDeviceNotVisible: the device is not there or not in the
	// connection's scope.
	ErrDeviceNotVisible = errors.New("wazuh: the connection can't link to this device")
	// ErrLinkConflict: the device has another linked agent, or the agent
	// is linked already.
	ErrLinkConflict = errors.New("wazuh: the device or the agent is linked already")
	// ErrAgentGone: Wazuh no longer lists the agent.
	ErrAgentGone = errors.New("wazuh: Wazuh no longer lists this agent")
	// ErrSuggestionNotFound: no open suggestion of that agent and device.
	ErrSuggestionNotFound = errors.New("wazuh: no open suggestion of this agent and device")
)

// Link links an agent to a device by a person's hand. An agent that is
// linked already, or a device another live agent of the connection is
// linked to, is a conflict: unlink first.
func (s *Service) Link(ctx context.Context, connID, agentID, deviceID, by string) (*AgentRow, error) {
	return s.link(ctx, connID, agentID, deviceID, by, LinkManual)
}

func (s *Service) link(ctx context.Context, connID, agentID, deviceID, by, kind string) (*AgentRow, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	a, err := loadAgent(ctx, s.o.DB, connID, agentID)
	if err != nil {
		return nil, err
	}
	if a.GoneMS != 0 {
		return nil, ErrAgentGone
	}
	d, err := s.visibleDevice(ctx, c, deviceID)
	if err != nil {
		return nil, err
	}
	if a.DeviceID != "" {
		if a.DeviceID == d.ID {
			return a, nil
		}
		return nil, ErrLinkConflict
	}
	var other int
	err = s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_agents WHERE connection_id = ? AND device_id = ? AND gone_ms = 0 AND agent_id <> ?`,
		connID, d.ID, agentID).Scan(&other)
	if err != nil {
		return nil, err
	}
	if other > 0 {
		return nil, ErrLinkConflict
	}
	// A proof of another device that the person overrules is refused, so
	// the next sync doesn't undo the person's link
	if pk, pid := proofOf(a); pk != "" && pid != d.ID {
		a.RefusedProof = proofKey(pk, pid)
	}
	a.DeviceID, a.LinkKind, a.LinkedBy, a.LinkedMS = d.ID, kind, by, s.o.Now().UnixMilli()
	a.OrgID = rowOrg(c, map[string]device{d.ID: d}, d.ID)
	if err := affected(s.o.DB.Exec(ctx, `UPDATE wazuh_agents SET device_id = ?, link_kind = ?, linked_ms = ?, linked_by = ?, refused_proof = ?,
		org_id = ? WHERE connection_id = ? AND agent_id = ? AND device_id = '' AND gone_ms = 0`,
		a.DeviceID, a.LinkKind, a.LinkedMS, a.LinkedBy, a.RefusedProof, nullable(a.OrgID), connID, agentID)); err != nil {
		return nil, ErrLinkConflict
	}
	_, _ = s.o.DB.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND state = 'open'`, connID, agentID)
	_, _ = s.o.DB.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND device_id = ? AND state = 'open'`, connID, d.ID)
	return a, nil
}

// Unlink removes an agent's link. A proven link is refused: the sync
// doesn't apply the same proof again. The device is not suggested for
// the agent again either (a rejected suggestion).
func (s *Service) Unlink(ctx context.Context, connID, agentID, by string) (*AgentRow, string, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, "", err
	}
	a, err := loadAgent(ctx, s.o.DB, connID, agentID)
	if err != nil {
		return nil, "", err
	}
	was := a.DeviceID
	if was == "" {
		return a, "", nil
	}
	if pk, pid := proofOf(a); pk != "" {
		a.RefusedProof = proofKey(pk, pid)
	}
	now := s.o.Now().UnixMilli()
	a.DeviceID, a.LinkKind, a.LinkedBy, a.LinkedMS = "", "", "", 0
	a.OrgID = rowOrg(c, nil, "")
	if err := writeLink(ctx, s.o.DB, a); err != nil {
		return nil, "", err
	}
	if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND device_id = ?`, connID, agentID, was); err != nil {
		return nil, "", err
	}
	_, err = s.o.DB.Exec(ctx, `INSERT INTO wazuh_link_suggestions (connection_id, agent_id, device_id, org_id, score, reasons, state,
		created_ms, updated_ms, decided_ms, decided_by) VALUES (?, ?, ?, ?, 0, '', 'rejected', ?, ?, ?, ?)`,
		connID, agentID, was, nullable(s.deviceOrgOf(ctx, c, was)), now, now, now, by)
	return a, was, err
}

// Pair names a suggestion: an agent and a device.
type Pair struct {
	AgentID  string `json:"agent_id"`
	DeviceID string `json:"device_id"`
}

// Outcome is what a bulk action did with one pair: confirmed, rejected,
// conflict (the device or the agent is linked meanwhile), not_found
// (no open suggestion of that pair), gone (Wazuh no longer lists the
// agent) or not_visible (the device left the connection's scope).
type Outcome struct {
	AgentID  string `json:"agent_id"`
	DeviceID string `json:"device_id"`
	Outcome  string `json:"outcome"`
}

// Confirm links each pair's agent to its device, one after the other: a
// conflict in one leaves the others as they are.
func (s *Service) Confirm(ctx context.Context, connID string, pairs []Pair, by string) ([]Outcome, error) {
	if _, err := s.usableConnection(ctx, connID); err != nil {
		return nil, err
	}
	out := make([]Outcome, 0, len(pairs))
	for _, p := range pairs {
		o := Outcome{AgentID: p.AgentID, DeviceID: p.DeviceID}
		var state string
		err := s.o.DB.QueryRow(ctx, `SELECT state FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND device_id = ?`,
			connID, p.AgentID, p.DeviceID).Scan(&state)
		switch {
		case err != nil || state != "open":
			o.Outcome = "not_found"
		default:
			_, err := s.link(ctx, connID, p.AgentID, p.DeviceID, by, LinkConfirmed)
			o.Outcome = outcomeOf(err, "confirmed")
			if o.Outcome == "error" {
				return out, err
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// Reject marks each pair's open suggestion rejected; it stays so.
func (s *Service) Reject(ctx context.Context, connID string, pairs []Pair, by string) ([]Outcome, error) {
	if _, err := s.usableConnection(ctx, connID); err != nil {
		return nil, err
	}
	now := s.o.Now().UnixMilli()
	out := make([]Outcome, 0, len(pairs))
	for _, p := range pairs {
		o := Outcome{AgentID: p.AgentID, DeviceID: p.DeviceID, Outcome: "rejected"}
		err := affected(s.o.DB.Exec(ctx, `UPDATE wazuh_link_suggestions SET state = 'rejected', decided_ms = ?, decided_by = ?, updated_ms = ?
			WHERE connection_id = ? AND agent_id = ? AND device_id = ? AND state = 'open'`, now, by, now, connID, p.AgentID, p.DeviceID))
		if errors.Is(err, ErrChanged) {
			o.Outcome = "not_found"
		} else if err != nil {
			return out, err
		}
		out = append(out, o)
	}
	return out, nil
}

func outcomeOf(err error, ok string) string {
	switch {
	case err == nil:
		return ok
	case errors.Is(err, ErrLinkConflict):
		return "conflict"
	case errors.Is(err, ErrAgentGone):
		return "gone"
	case errors.Is(err, ErrDeviceNotVisible):
		return "not_visible"
	case errors.Is(err, ErrAgentNotFound):
		return "not_found"
	}
	return "error"
}

// usableConnection loads a connection whose organization is there.
func (s *Service) usableConnection(ctx context.Context, connID string) (*Connection, error) {
	c, err := loadConnection(ctx, s.o.DB, connID)
	if err != nil {
		return nil, err
	}
	if s.orgMissing(ctx, c) {
		return nil, errOrgGone
	}
	return c, nil
}

// visibleDevice reads one device the connection sees.
func (s *Service) visibleDevice(ctx context.Context, c *Connection, id string) (device, error) {
	var d device
	if !DeviceIDPattern.MatchString(id) {
		return d, ErrDeviceNotVisible
	}
	cond, args := scopeCondition(c)
	var addr string
	err := s.o.DB.QueryRow(ctx, `SELECT p.id, COALESCE(p.hostname, ''), COALESCE(p.ip, ''), `+deviceOrg+` FROM peers p
		WHERE p.id = ? AND `+peersAlive(s.o.DB)+cond, append([]any{id}, args...)...).Scan(&d.ID, &d.Host, &addr, &d.OrgID)
	if err != nil {
		return d, ErrDeviceNotVisible
	}
	d.Addr = normalAddr(addr)
	if c.Scope == ScopeOrganization {
		d.OrgID = c.OrgID
	}
	return d, nil
}

func (s *Service) deviceOrgOf(ctx context.Context, c *Connection, id string) string {
	if c.Scope == ScopeOrganization {
		return c.OrgID
	}
	var org string
	_ = s.o.DB.QueryRow(ctx, `SELECT `+deviceOrg+` FROM peers p WHERE p.id = ?`, id).Scan(&org)
	return org
}

// DeviceReportsAgent records that a device reports an agent of the
// connection as its own (part C3 calls it from the device's report); the
// next sync links them. An empty agentID clears what the device reported.
func (s *Service) DeviceReportsAgent(ctx context.Context, connID, deviceID, agentID string) error {
	if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_agents SET reported_device_id = '' WHERE connection_id = ? AND reported_device_id = ? AND agent_id <> ?`,
		connID, deviceID, agentID); err != nil {
		return err
	}
	if agentID == "" {
		return nil
	}
	_, err := s.o.DB.Exec(ctx, `UPDATE wazuh_agents SET reported_device_id = ? WHERE connection_id = ? AND agent_id = ?`, deviceID, connID, agentID)
	return err
}

// AgentRegistered records that NeoDesk registered an agent of the
// connection for a device (part C1 calls it after the registration); the
// next sync links them.
func (s *Service) AgentRegistered(ctx context.Context, connID, agentID, deviceID string) error {
	_, err := s.o.DB.Exec(ctx, `UPDATE wazuh_agents SET registered_device_id = ? WHERE connection_id = ? AND agent_id = ?`, deviceID, connID, agentID)
	return err
}

// Relink works the links and suggestions of a connection out again from
// what is stored, without asking Wazuh.
func (s *Service) Relink(ctx context.Context, connID string) (*SyncResult, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	res := &SyncResult{ConnectionID: connID}
	return res, s.relink(ctx, c, s.o.Now().UnixMilli(), res)
}
