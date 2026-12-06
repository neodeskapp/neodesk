package wazuh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/auditlog"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// How agents are linked to devices (B2, design rule 7, W60).
//
// A connection sees the devices of its scope: a connection of the server
// every device that is not deleted, a connection of an organization the
// devices of that organization (org_devices). It never links to, or
// suggests, a device outside it; host names repeat across organizations.
// A link holds only while the device's organization fits the connection:
// moving, deleting or re-numbering a device acts on its links in the same
// transaction (db package, wazuh_links.go), and every read checks the fit
// again (linkFits).
//
// Only two proofs link without a person, both ones NeoDesk can
// authenticate: the device reports the agent as its own over its sealed
// channel (reported_device_id, part C3), and NeoDesk registered the agent
// for the device (registered_device_id, C1). The device's report is the
// stronger. A proof naming a device the connection can't see, or one that
// isn't there, links nothing. When several live agents prove the same
// device, the stronger proof wins, then the connected agent; agents still
// equal link nothing until one of them is gone. A proof beats a person's
// link to the same device and says so: an audit entry and a note of the
// sync name the link it replaced. A person who unlinks a proven link
// refuses that proof (refused_proof); the sync doesn't apply it again while
// it stays the same.
//
// Everything else is a suggestion that a person confirms or rejects,
// singly or in bulk, and that the sync never applies: the agent's label
// neodesk.device_id (LabelScore, "the agent says it is this device": the
// label is written by whoever is root on the endpoint, so it proves
// nothing), the form <host name>-<device id> NeoDesk gives the agents it
// registers (NeoDeskNameScore), the device's host name (HostNameScore) or
// its first part (ShortNameScore), plus AddressScore for an address in
// common. A rejected suggestion stays rejected while the agent exists. A
// device that has a linked agent is suggested for no other.
//
// Every change of a link is a write of the row the change read (its rev):
// a person's link or unlink and the sync never overwrite each other, and
// one linked agent per connection and device is a unique index.

// Scores of a suggestion.
const (
	LabelScore       = 100
	NeoDeskNameScore = 60
	HostNameScore    = 50
	ShortNameScore   = 40
	AddressScore     = 30
)

// Reasons of a suggestion, in its reasons column and answers.
const (
	ReasonLabel       = "label"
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

// proofOf is the strongest proof an agent carries: its kind and device.
// A label is no proof.
func proofOf(a *AgentRow) (kind, deviceID string) {
	switch {
	case a.ReportedDeviceID != "":
		return LinkReported, a.ReportedDeviceID
	case a.RegisteredDeviceID != "":
		return LinkRegistered, a.RegisteredDeviceID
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
		return 2
	case LinkRegistered:
		return 1
	}
	return 0
}

// linkFits reports whether a link to a device holds for the connection:
// the device is one it sees, and for a connection of the server the row's
// organization is the device's now.
func linkFits(c *Connection, devices map[string]device, a *AgentRow) bool {
	d, ok := devices[a.DeviceID]
	if !ok {
		return false
	}
	return c.Scope == ScopeOrganization || a.OrgID == d.OrgID
}

// relink works out every live agent's link from what is stored and
// writes the ones that changed, each against the row it read, then the
// suggestions. A row a person changed meanwhile is left as the person
// left it.
func (s *Service) relink(ctx context.Context, c *Connection, now int64, res *SyncResult) error {
	devices, err := s.visibleDevices(ctx, c)
	if err != nil {
		return err
	}
	agents, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 ORDER BY agent_id`, c.ID)
	if err != nil {
		return err
	}
	if s.beforeRelinkWrite != nil {
		s.beforeRelinkWrite()
	}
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
	// The wanted state of each agent; ends before starts, so the unique
	// index never sees two links to one device
	type change struct {
		a, next  *AgentRow
		replaced string
	}
	var ends, starts []change
	linked := map[string]bool{}
	byDevice := map[string]*AgentRow{}
	for _, a := range agents {
		if a.DeviceID != "" {
			byDevice[a.DeviceID] = a
		}
	}
	for _, a := range agents {
		next := *a
		_, id := proofOf(a)
		replaced := ""
		switch {
		case winner[a.AgentID] != "":
			next.DeviceID, next.LinkKind, next.LinkedBy = id, winner[a.AgentID], ""
			if holder := byDevice[id]; holder != nil && holder.AgentID != a.AgentID && !isProof(holder.LinkKind) {
				replaced = "the " + holder.LinkKind + " link of agent " + holder.AgentID
			}
			if a.DeviceID != "" && a.DeviceID != id && !isProof(a.LinkKind) {
				replaced = joinNote(replaced, "its own "+a.LinkKind+" link to device "+a.DeviceID)
			}
		case (a.LinkKind == LinkConfirmed || a.LinkKind == LinkManual) && !taken[a.DeviceID] && linkFits(c, devices, a):
			// a person's link stays while its device is there and fits
		default:
			next.DeviceID, next.LinkKind, next.LinkedBy = "", "", ""
		}
		if next.DeviceID != a.DeviceID || next.LinkKind != a.LinkKind {
			next.LinkedMS = now
			if next.DeviceID == "" {
				next.LinkedMS = 0
			}
		}
		next.OrgID = rowOrg(c, devices, next.DeviceID)
		if next.DeviceID == a.DeviceID && next.LinkKind == a.LinkKind && next.OrgID == a.OrgID && next.LinkedMS == a.LinkedMS {
			if next.DeviceID != "" {
				linked[next.DeviceID] = true
			}
			continue
		}
		if a.DeviceID != "" && next.DeviceID != a.DeviceID {
			end := next
			end.DeviceID, end.LinkKind, end.LinkedBy, end.LinkedMS = "", "", "", 0
			end.OrgID = rowOrg(c, devices, "")
			ends = append(ends, change{a: a, next: &end})
		}
		if next.DeviceID != "" {
			starts = append(starts, change{a: a, next: &next, replaced: replaced})
		}
	}
	for _, ch := range ends {
		n := *ch.next
		n.Rev = ch.a.Rev
		if err := writeLink(ctx, s.o.DB, &n); err != nil {
			if errors.Is(err, errRaced) {
				continue
			}
			return err
		}
		ch.a.Rev, ch.a.DeviceID = n.Rev, ""
		res.Unlinked++
	}
	for _, ch := range starts {
		n := *ch.next
		n.Rev = ch.a.Rev
		err := writeLink(ctx, s.o.DB, &n)
		if errors.Is(err, errRaced) {
			continue
		}
		if err != nil {
			// Another agent holds the device now: a person linked it
			// meanwhile
			continue
		}
		linked[n.DeviceID] = true
		res.Linked++
		if ch.replaced != "" {
			note := "agent " + n.AgentID + " linked to device " + n.DeviceID + " by " + proofName(n.LinkKind) + "; it replaced " + ch.replaced
			res.Notes = append(res.Notes, note)
			if s.o.Audit != nil {
				s.o.Audit(auditlog.WithRefs(ctx, n.DeviceID, n.OrgID), "wazuh_agent_linked", Label(c)+": "+note)
			}
		}
	}
	for _, a := range agents {
		if a.DeviceID != "" && linkFits(c, devices, a) {
			linked[a.DeviceID] = true
		}
	}
	agents, err = loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 ORDER BY agent_id`, c.ID)
	if err != nil {
		return err
	}
	return s.suggest(ctx, c, agents, devices, linked, now, res)
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + " and " + b
}

func proofName(kind string) string {
	switch kind {
	case LinkReported:
		return "the device's own report"
	case LinkRegistered:
		return "NeoDesk's registration"
	}
	return kind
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

// candidatesFor scores the devices that may be an agent's: the device its
// label names, then by host name.
func candidatesFor(a *AgentRow, devices map[string]device, byHost, byShort map[string][]device, linked map[string]bool) []candidate {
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
	if d, ok := devices[a.LabelDeviceID]; ok && a.LabelDeviceID != "" {
		add(d, LabelScore, ReasonLabel)
	}
	name := strings.ToLower(a.Name)
	if name != "" {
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
	}
	addr := usefulAddr(a.IP)
	out := make([]candidate, 0, len(scores))
	for id, cand := range scores {
		if d := devices[id]; addr != "" && d.Addr == addr {
			cand.score += AddressScore
			cand.reasons = append(cand.reasons, ReasonAddress)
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
// agents and removes the open ones that no longer hold; a suggestion that
// didn't change is not written. Rejected ones stay.
func (s *Service) suggest(ctx context.Context, c *Connection, agents []*AgentRow, devices map[string]device, linked map[string]bool, now int64, res *SyncResult) error {
	byHost, byShort := map[string][]device{}, map[string][]device{}
	for _, d := range devices {
		h := strings.ToLower(strings.TrimSpace(d.Host))
		if h == "" {
			continue
		}
		byHost[h] = append(byHost[h], d)
		byShort[shortName(h)] = append(byShort[shortName(h)], d)
	}
	type key struct{ agent, device string }
	type stored struct {
		state, reasons, org string
		score               int
	}
	existing := map[key]stored{}
	rows, err := s.o.DB.Query(ctx, `SELECT agent_id, device_id, state, score, reasons, COALESCE(org_id, '') FROM wazuh_link_suggestions
		WHERE connection_id = ?`, c.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var st stored
		if err := rows.Scan(&k.agent, &k.device, &st.state, &st.score, &st.reasons, &st.org); err != nil {
			rows.Close()
			return err
		}
		existing[k] = st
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
		for _, cand := range candidatesFor(a, devices, byHost, byShort, linked) {
			k := key{a.AgentID, cand.deviceID}
			want[k] = true
			org := devices[cand.deviceID].OrgID
			reasons := strings.Join(cand.reasons, ",")
			old, ok := existing[k]
			switch {
			case ok && old.state == "rejected":
			case ok && old.score == cand.score && old.reasons == reasons && old.org == org:
			case ok:
				if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_link_suggestions SET score = ?, reasons = ?, org_id = ?, updated_ms = ?
					WHERE connection_id = ? AND agent_id = ? AND device_id = ? AND state = 'open'`,
					cand.score, reasons, nullable(org), now, c.ID, a.AgentID, cand.deviceID); err != nil {
					return err
				}
			default:
				if _, err := s.o.DB.Exec(ctx, `INSERT INTO wazuh_link_suggestions (connection_id, agent_id, device_id, org_id, score,
					reasons, state, created_ms, updated_ms) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?) ON CONFLICT DO NOTHING`,
					c.ID, a.AgentID, cand.deviceID, nullable(org), cand.score, reasons, now, now); err != nil {
					return err
				}
				res.Suggested++
			}
		}
	}
	for k, st := range existing {
		if st.state == "open" && !want[k] {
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
	// is linked already, or it changed meanwhile.
	ErrLinkConflict = errors.New("wazuh: the device or the agent is linked already")
	// ErrAgentGone: Wazuh no longer lists the agent.
	ErrAgentGone = errors.New("wazuh: Wazuh no longer lists this agent")
	// ErrSuggestionNotFound: no open suggestion of that agent and device.
	ErrSuggestionNotFound = errors.New("wazuh: no open suggestion of this agent and device")
)

// Link links an agent to a device by a person's hand. An agent that is
// linked already, or a device another agent of the connection is linked
// to, is a conflict: unlink first.
func (s *Service) Link(ctx context.Context, connID, agentID, deviceID, by string) (*AgentRow, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	d, err := s.visibleDevice(ctx, c, deviceID)
	if err != nil {
		return nil, err
	}
	var out *AgentRow
	err = s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		out, err = s.linkTx(ctx, tx, c, agentID, d, by, LinkManual)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// linkTx links an agent within tx against the row it reads: the agent
// must be unlinked and live, the device free.
func (s *Service) linkTx(ctx context.Context, tx *store.Tx, c *Connection, agentID string, d device, by, kind string) (*AgentRow, error) {
	a, err := loadAgent(ctx, tx, c.ID, agentID)
	if err != nil {
		return nil, err
	}
	if a.GoneMS != 0 {
		return nil, ErrAgentGone
	}
	if a.DeviceID != "" {
		if a.DeviceID == d.ID {
			return a, nil
		}
		return nil, ErrLinkConflict
	}
	var other int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_agents WHERE connection_id = ? AND device_id = ? AND agent_id <> ?`,
		c.ID, d.ID, agentID).Scan(&other); err != nil {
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
	if err := writeLink(ctx, tx, a); err != nil {
		// Changed meanwhile, or the unique index found another link
		return nil, ErrLinkConflict
	}
	if _, err := tx.Exec(ctx, `DELETE FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND state = 'open'`, c.ID, agentID); err != nil {
		return nil, err
	}
	return a, nil
}

// Unlink removes an agent's link against the row it reads. A proven link
// is refused: the sync doesn't apply the same proof again. The device is
// not suggested for the agent again either (a rejected suggestion).
func (s *Service) Unlink(ctx context.Context, connID, agentID, by string) (*AgentRow, string, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, "", err
	}
	var out *AgentRow
	var was string
	err = s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		a, err := loadAgent(ctx, tx, connID, agentID)
		if err != nil {
			return err
		}
		out, was = a, a.DeviceID
		if was == "" {
			return nil
		}
		wasOrg := a.OrgID
		if pk, pid := proofOf(a); pk != "" {
			a.RefusedProof = proofKey(pk, pid)
		}
		now := s.o.Now().UnixMilli()
		a.DeviceID, a.LinkKind, a.LinkedBy, a.LinkedMS = "", "", "", 0
		a.OrgID = rowOrg(c, nil, "")
		if err := writeLink(ctx, tx, a); err != nil {
			if errors.Is(err, errRaced) {
				return ErrLinkConflict
			}
			return err
		}
		if wasOrg == "" {
			wasOrg = s.deviceOrgOf(ctx, c, was)
		}
		_, err = tx.Exec(ctx, `INSERT INTO wazuh_link_suggestions (connection_id, agent_id, device_id, org_id, score, reasons, state,
			created_ms, updated_ms, decided_ms, decided_by) VALUES (?, ?, ?, ?, 0, '', 'rejected', ?, ?, ?, ?)
			ON CONFLICT (connection_id, agent_id, device_id) DO UPDATE SET state = 'rejected', decided_ms = excluded.decided_ms,
			decided_by = excluded.decided_by, updated_ms = excluded.updated_ms`,
			connID, agentID, was, nullable(wasOrg), now, now, now, by)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	return out, was, nil
}

// Pair names a suggestion: an agent and a device.
type Pair struct {
	AgentID  string `json:"agent_id"`
	DeviceID string `json:"device_id"`
}

// Outcome is what a bulk action did with one pair: confirmed, rejected,
// conflict (the device or the agent is linked meanwhile), not_found
// (no open suggestion of that pair), gone (Wazuh no longer lists the
// agent) or not_visible (the device left the connection's scope). OrgID
// is the device's organization, for the audit entries.
type Outcome struct {
	AgentID  string `json:"agent_id"`
	DeviceID string `json:"device_id"`
	Outcome  string `json:"outcome"`
	OrgID    string `json:"-"`
}

// Confirm links each pair's agent to its device, each in a transaction of
// its own: a conflict in one leaves the others as they are.
func (s *Service) Confirm(ctx context.Context, connID string, pairs []Pair, by string) ([]Outcome, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	out := make([]Outcome, 0, len(pairs))
	for _, p := range pairs {
		o := Outcome{AgentID: p.AgentID, DeviceID: p.DeviceID}
		d, derr := s.visibleDevice(ctx, c, p.DeviceID)
		o.OrgID = d.OrgID
		err := s.o.DB.InTx(ctx, func(tx *store.Tx) error {
			var state string
			if err := tx.QueryRow(ctx, `SELECT state FROM wazuh_link_suggestions WHERE connection_id = ? AND agent_id = ? AND device_id = ?`,
				connID, p.AgentID, p.DeviceID).Scan(&state); err != nil || state != "open" {
				return ErrSuggestionNotFound
			}
			if derr != nil {
				return derr
			}
			_, err := s.linkTx(ctx, tx, c, p.AgentID, d, by, LinkConfirmed)
			return err
		})
		if errors.Is(err, ErrSuggestionNotFound) {
			o.Outcome = "not_found"
		} else {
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
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	now := s.o.Now().UnixMilli()
	out := make([]Outcome, 0, len(pairs))
	for _, p := range pairs {
		o := Outcome{AgentID: p.AgentID, DeviceID: p.DeviceID, Outcome: "rejected", OrgID: s.deviceOrgOf(ctx, c, p.DeviceID)}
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

// DeviceOrg is the organization a device's rows of the connection carry:
// the connection's, or for a connection of the server the device's own.
func (s *Service) DeviceOrg(ctx context.Context, c *Connection, id string) string {
	return s.deviceOrgOf(ctx, c, id)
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
