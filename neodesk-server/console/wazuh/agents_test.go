package wazuh

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// fakeAgents is a Wazuh 4.x that answers the agent list in pages of
// pageSize and the labels of active agents; everything else of Client is
// not called by the sync.
type fakeAgents struct {
	Client
	mu       sync.Mutex
	agents   []Agent
	labels   map[string]map[string]string
	pageSize int
	// failPage makes that page (from 0) fail; -1 none.
	failPage int
	// dropAfterFirst removes the first agent after the first page, as
	// when an agent is deleted while the sync pages.
	dropAfterFirst bool
	// hideManager leaves agent 000 out, as for a role narrowed to some
	// agents.
	hideManager bool
	pages       int
	labelReads  []string
}

func newFakeAgents(agents ...Agent) *fakeAgents {
	f := &fakeAgents{pageSize: 2, failPage: -1, labels: map[string]map[string]string{}}
	f.agents = append([]Agent{{ID: "000", Name: "wazuh.manager", Status: "active", Version: "Wazuh v4.14.11", IP: "127.0.0.1"}}, agents...)
	return f
}

func (f *fakeAgents) ManagerAgent() string { return "000" }

func (f *fakeAgents) Agents(_ context.Context, q AgentQuery) (*AgentPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	page := f.pages
	f.pages++
	if page == f.failPage {
		return nil, &RequestError{Target: TargetAPI, Kind: KindFailed, Status: 500, Message: "Wazuh failed with an internal error."}
	}
	list := f.agents
	if f.hideManager {
		list = list[1:]
	}
	if f.dropAfterFirst && page == 1 {
		f.agents = append(f.agents[:1:1], f.agents[2:]...)
		list = f.agents
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	end := min(q.Offset+f.pageSize, len(list))
	out := &AgentPage{Total: len(list)}
	if q.Offset < len(list) {
		out.Agents = append([]Agent{}, list[q.Offset:end]...)
	}
	return out, nil
}

func (f *fakeAgents) AgentLabels(_ context.Context, id string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labelReads = append(f.labelReads, id)
	for _, a := range f.agents {
		if a.ID == id && a.Status != "active" {
			return nil, ErrAgentNotActive
		}
	}
	return f.labels[id], nil
}

func (f *fakeAgents) set(agents ...Agent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.agents = append(f.agents[:1:1], agents...)
}

func (f *fakeAgents) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages, f.failPage, f.dropAfterFirst, f.labelReads = 0, -1, false, nil
}

// fleet is a test server with organizations acme and globex and their
// devices, a service and a fake Wazuh per connection.
type fleet struct {
	t     *testing.T
	db    *store.DB
	s     *Service
	now   time.Time
	fakes map[string]*fakeAgents
}

func newFleet(t *testing.T, db *store.DB) *fleet {
	t.Helper()
	fl := &fleet{t: t, db: db, s: testService(t, db), now: time.UnixMilli(1_800_000_000_000), fakes: map[string]*fakeAgents{}}
	fl.s.o.Now = func() time.Time { return fl.now }
	fl.s.clientFor = func(c *Connection) (Client, error) {
		f := fl.fakes[c.ID]
		if f == nil {
			return nil, errors.New("no fake for " + c.ID)
		}
		return f, nil
	}
	fl.exec(`INSERT INTO organizations (id, name, slug) VALUES ('acme', 'Acme', 'acme'), ('globex', 'Globex', 'globex')`)
	return fl
}

func (fl *fleet) exec(q string, args ...any) {
	fl.t.Helper()
	if _, err := fl.db.Exec(fl.t.Context(), q, args...); err != nil {
		fl.t.Fatalf("%s: %v", q, err)
	}
}

// device adds a device of an organization ("" for none).
func (fl *fleet) device(id, host, ip, org string) {
	fl.t.Helper()
	fl.exec(`INSERT INTO peers (id, hostname, ip) VALUES (?, ?, ?)`, id, host, ip)
	if org != "" {
		fl.exec(`INSERT INTO org_devices (org_id, device_id) VALUES (?, ?)`, org, id)
	}
}

func (fl *fleet) connection(scope, org string, agents ...Agent) (*Connection, *fakeAgents) {
	fl.t.Helper()
	in := Input{Name: ptr("Wazuh " + scope + org), APIURL: ptr("https://wazuh.example.org:55000"), Scope: ptr(scope)}
	if org != "" {
		in.OrgID = ptr(org)
	}
	c, err := fl.s.Create(fl.t.Context(), in, "test")
	if err != nil {
		fl.t.Fatal(err)
	}
	f := newFakeAgents(agents...)
	fl.fakes[c.ID] = f
	return c, f
}

func (fl *fleet) sync(c *Connection) *SyncResult {
	fl.t.Helper()
	res, err := fl.s.SyncAgentsNow(fl.t.Context(), c.ID)
	if err != nil {
		fl.t.Fatal(err)
	}
	return res
}

func (fl *fleet) agent(c *Connection, id string) *AgentRow {
	fl.t.Helper()
	a, err := loadAgent(fl.t.Context(), fl.db, c.ID, id)
	if err != nil {
		fl.t.Fatalf("agent %s: %v", id, err)
	}
	return a
}

func (fl *fleet) suggestions(c *Connection) map[string]string {
	fl.t.Helper()
	rows, err := fl.db.Query(fl.t.Context(), `SELECT agent_id, device_id, state FROM wazuh_link_suggestions WHERE connection_id = ?`, c.ID)
	if err != nil {
		fl.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var a, d, st string
		if err := rows.Scan(&a, &d, &st); err != nil {
			fl.t.Fatal(err)
		}
		out[a+">"+d] = st
	}
	return out
}

func active(id, name, ip string) Agent {
	return Agent{ID: id, Name: name, IP: ip, RegisterIP: "any", Status: "active", Version: "Wazuh v4.14.11",
		LastKeepAlive: "2027-01-15T08:00:00+00:00", DateAdd: "2026-12-01T08:00:00+00:00", Groups: []string{"default"}, Node: "node01"}
}

// The sync stores every agent with its fields as Wazuh sent them,
// paged; an agent Wazuh stops listing is marked gone and removed only
// after the grace period, keeping its link meanwhile.
func TestAgentSyncStoresAgentsAndRemovesGoneOnesAfterTheGracePeriod(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "pc-01", "203.0.113.5:40000", "")
		a1 := active("001", "pc-01", "203.0.113.5")
		a1.OS = AgentOS{Name: "Microsoft Windows 11 Pro", Platform: "windows", Version: "10.0.26100", Arch: "x86_64"}
		c, f := fl.connection(ScopeServer, "", a1, active("002", "pc-02", "198.51.100.2"),
			Agent{ID: "003", Name: "pc-03", IP: "any", RegisterIP: "any", Status: "never_connected", DateAdd: "2026-12-01T08:00:00+00:00"})
		f.labels["001"] = map[string]string{LabelDeviceID: "100000001"}
		res := fl.sync(c)
		if !res.Complete || res.Agents != 4 || res.Total != 4 || res.New != 4 || res.Error != "" || res.Linked != 1 {
			t.Fatalf("first sync: %+v", res)
		}
		// pages of two: 2 page requests, labels of the two active agents
		if res.Requests != 2+2 || res.LabelsRead != 2 {
			t.Errorf("requests %d, labels read %d", res.Requests, res.LabelsRead)
		}
		got := fl.agent(c, "001")
		if got.Name != "pc-01" || got.IP != "203.0.113.5" || got.RegisterIP != "any" || got.Version != "4.14.11" || got.VersionNum != 4014011 ||
			got.Status != "active" || got.OSName != "Microsoft Windows 11 Pro" || got.OSPlatform != "windows" || got.OSArch != "x86_64" ||
			strings.Join(got.Groups, ",") != "default" || got.Node != "node01" || got.LastKeepAliveMS != time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC).UnixMilli() ||
			got.FirstSeenMS != fl.now.UnixMilli() || got.DeviceID != "100000001" || got.LinkKind != LinkLabel || got.HiddenCount != 0 {
			t.Errorf("agent 001: %+v", got)
		}
		if m := fl.agent(c, "000"); m.LastKeepAliveMS != 0 && m.Status != "active" {
			t.Errorf("manager: %+v", m)
		}

		// 002 is deleted in Wazuh
		f.set(a1, Agent{ID: "003", Name: "pc-03", Status: "never_connected"})
		fl.now = fl.now.Add(AgentSyncEvery)
		res = fl.sync(c)
		if !res.Complete || res.Gone != 1 || res.Removed != 0 {
			t.Fatalf("second sync: %+v", res)
		}
		if g := fl.agent(c, "002"); g.GoneMS != fl.now.UnixMilli() {
			t.Errorf("002 not marked gone: %+v", g)
		}
		// 001 disappears too; within the grace period it keeps its link
		f.set(Agent{ID: "003", Name: "pc-03", Status: "never_connected"})
		fl.now = fl.now.Add(AgentGrace - time.Minute)
		fl.sync(c)
		if g := fl.agent(c, "001"); g.GoneMS == 0 || g.DeviceID != "100000001" {
			t.Errorf("001 within grace: %+v", g)
		}
		if g := fl.agent(c, "002"); g.GoneMS == 0 {
			t.Errorf("002 within grace: %+v", g)
		}
		firstSeen := fl.agent(c, "001").FirstSeenMS
		// 002 is past its grace period now, 001 not yet
		fl.now = fl.now.Add(2 * time.Minute)
		res = fl.sync(c)
		if res.Removed != 1 {
			t.Errorf("after grace: %+v", res)
		}
		if _, err := loadAgent(t.Context(), db, c.ID, "002"); !errors.Is(err, ErrAgentNotFound) {
			t.Errorf("002 after its grace period: %v", err)
		}
		// 001 comes back: no longer gone, still linked
		f.set(a1, Agent{ID: "003", Name: "pc-03", Status: "never_connected"})
		fl.sync(c)
		if g := fl.agent(c, "001"); g.GoneMS != 0 || g.DeviceID != "100000001" || g.LinkKind != LinkLabel || g.FirstSeenMS != firstSeen {
			t.Errorf("001 back: %+v", g)
		}
	})
}

// A sync that read only part of the list marks no agent gone: a failed
// page, a total that changed between pages, or a list without the
// manager's own agent (a role narrowed to some agents answers 200 with
// fewer items).
func TestAgentSyncThatReadPartOfTheListMarksNothingGone(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		c, f := fl.connection(ScopeServer, "", active("001", "a1", ""), active("002", "a2", ""), active("003", "a3", ""), active("004", "a4", ""))
		if res := fl.sync(c); !res.Complete {
			t.Fatalf("first: %+v", res)
		}
		for name, prepare := range map[string]func(){
			"failed page":      func() { f.failPage = 1 },
			"total changed":    func() { f.dropAfterFirst = true },
			"no manager agent": func() { f.hideManager = true },
		} {
			f.reset()
			f.hideManager = false
			f.set(active("001", "a1", ""), active("002", "a2", ""), active("003", "a3", ""), active("004", "a4", ""))
			prepare()
			fl.now = fl.now.Add(AgentSyncEvery)
			res := fl.sync(c)
			if res.Complete || res.Gone != 0 {
				t.Errorf("%s: %+v", name, res)
			}
			gone := 0
			for _, id := range []string{"000", "001", "002", "003", "004"} {
				if fl.agent(c, id).GoneMS != 0 {
					gone++
				}
			}
			if gone != 0 {
				t.Errorf("%s: %d agents marked gone", name, gone)
			}
		}
		// The failed page is the sync's error, and its record keeps the
		// last success
		f.reset()
		f.hideManager = false
		f.failPage = 0
		fl.now = fl.now.Add(AgentSyncEvery)
		res := fl.sync(c)
		st, _ := fl.s.SyncStateOf(t.Context(), c.ID, SyncAgents)
		if res.Error == "" || st.Error == "" || st.LastOKMS == 0 || st.LastOKMS >= st.LastRunMS || st.Complete {
			t.Errorf("failed sync: %+v, state %+v", res, st)
		}
	})
}

// Values from Wazuh that fail their pattern are stored empty and
// counted, never stored raw: markup, control bytes, 10 kB.
func TestAgentSyncStoresNoHostileValues(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		long := strings.Repeat("A", 10<<10)
		c, f := fl.connection(ScopeServer, "", Agent{
			ID: "001", Name: "<script>alert(1)</script>", IP: "10.0.0.1\x00evil", RegisterIP: long, Status: "active\r\nX-Evil: 1",
			Version: "Wazuh v4.14.11<b>", LastKeepAlive: long, DateAdd: "yesterday", Node: "node\x1b[31m",
			OS:     AgentOS{Name: "<img src=x onerror=alert(1)>", Platform: long, Version: "1\n2", Arch: "x86_64;rm -rf"},
			Groups: []string{"default", "<b>g</b>", long},
		}, Agent{ID: "../etc", Name: "bad-id", Status: "active"}, Agent{ID: "002", Name: long, Status: "active"})
		f.labels["002"] = map[string]string{LabelDeviceID: "<script>"}
		res := fl.sync(c)
		a := fl.agent(c, "001")
		if a.Name != "" || a.IP != "" || a.RegisterIP != "" || a.Status != "" || a.Version != "" || a.LastKeepAliveMS != 0 ||
			a.RegisteredMS != 0 || a.Node != "" || a.OSName != "" || a.OSPlatform != "" || a.OSVersion != "" || a.OSArch != "" ||
			strings.Join(a.Groups, ",") != "default" {
			t.Errorf("stored: %+v", a)
		}
		if a.HiddenCount != 14 {
			t.Errorf("hidden count %d", a.HiddenCount)
		}
		if b := fl.agent(c, "002"); b.Name != "" || b.HiddenCount != 1 {
			t.Errorf("10 kB name: %+v", b)
		}
		if _, err := loadAgent(t.Context(), db, c.ID, "../etc"); !errors.Is(err, ErrAgentNotFound) {
			t.Errorf("an agent with an id Wazuh doesn't give is stored: %v", err)
		}
		// 14 of 001, the name of 002, the bad id, and the label of 002
		if res.Hidden != 17 || res.LabelsRead != 1 {
			t.Errorf("sync hidden %d: %+v", res.Hidden, res)
		}
		var raw string
		_ = db.QueryRow(t.Context(), `SELECT name || ip || register_ip || status || os_name || agent_groups || node || label_device_id FROM wazuh_agents`).Scan(&raw)
		for _, bad := range []string{"<", "\x00", "\r", "\x1b", "AAAA"} {
			if strings.Contains(raw, bad) {
				t.Errorf("a stored row holds %q", bad)
			}
		}
	})
}

// The label links an agent to a device the connection sees, and nothing
// else: a device of another organization, a deleted device, an unknown
// id. A connection of an organization writes its organization into every
// row; a connection of the server the linked device's.
func TestLabelLinksOnlyDevicesTheConnectionSees(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "acme-pc", "", "acme")
		fl.device("100000002", "globex-pc", "", "globex")
		fl.device("100000003", "deleted-pc", "", "acme")
		fl.exec(db.Pick(`UPDATE peers SET soft_deleted = 1 WHERE id = '100000003'`, `UPDATE peers SET soft_deleted = TRUE WHERE id = '100000003'`))
		agents := []Agent{active("001", "a1", ""), active("002", "a2", ""), active("003", "a3", ""), active("004", "a4", "")}
		labels := map[string]map[string]string{
			"001": {LabelDeviceID: "100000001"}, // acme's own
			"002": {LabelDeviceID: "100000002"}, // globex's
			"003": {LabelDeviceID: "100000003"}, // deleted
			"004": {LabelDeviceID: "999999999"}, // unknown
		}
		acme, fa := fl.connection(ScopeOrganization, "acme", agents...)
		fa.labels = labels
		fl.sync(acme)
		want := map[string]string{"000": "", "001": "100000001", "002": "", "003": "", "004": ""}
		for id, dev := range want {
			a := fl.agent(acme, id)
			if a.DeviceID != dev || (dev != "" && a.LinkKind != LinkLabel) || a.OrgID != "acme" {
				t.Errorf("acme's connection, agent %s: device %q kind %q org %q", id, a.DeviceID, a.LinkKind, a.OrgID)
			}
		}

		server, fs := fl.connection(ScopeServer, "", agents...)
		fs.labels = labels
		fl.sync(server)
		for id, w := range map[string][2]string{"001": {"100000001", "acme"}, "002": {"100000002", "globex"}, "003": {"", ""}, "004": {"", ""}, "000": {"", ""}} {
			if a := fl.agent(server, id); a.DeviceID != w[0] || a.OrgID != w[1] {
				t.Errorf("server's connection, agent %s: device %q org %q", id, a.DeviceID, a.OrgID)
			}
		}
		// The device moves to globex: acme's connection drops the link, the
		// server's writes the new organization into the row
		fl.exec(`UPDATE org_devices SET org_id = 'globex' WHERE device_id = '100000001'`)
		fl.now = fl.now.Add(AgentSyncEvery)
		fl.sync(acme)
		fl.sync(server)
		if a := fl.agent(acme, "001"); a.DeviceID != "" || a.LinkKind != "" || a.OrgID != "acme" {
			t.Errorf("acme after the move: %+v", a)
		}
		if a := fl.agent(server, "001"); a.DeviceID != "100000001" || a.OrgID != "globex" {
			t.Errorf("server after the move: %+v", a)
		}
	})
}

// NeoDesk's registration and the device's own report link exactly too
// (rows made by hand until parts C1 and C3 write them), stronger than a
// label; two agents with the same proof link neither unless one is
// connected and the other isn't.
func TestRegisteredAndReportedLinksAndTwoAgentsWithOneProof(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "pc-01", "", "")
		fl.device("100000002", "pc-02", "", "")
		c, f := fl.connection(ScopeServer, "", active("001", "x1", ""), active("002", "x2", ""), active("003", "x3", ""), active("004", "x4", ""))
		f.labels["001"] = map[string]string{LabelDeviceID: "100000001"}
		f.labels["002"] = map[string]string{LabelDeviceID: "100000001"}
		fl.sync(c)
		if fl.agent(c, "001").DeviceID != "" || fl.agent(c, "002").DeviceID != "" {
			t.Error("two connected agents with one label: one was linked")
		}
		// NeoDesk registered 003 for device 2; device 1 reports 004
		ctx := t.Context()
		if err := fl.s.AgentRegistered(ctx, c.ID, "003", "100000002"); err != nil {
			t.Fatal(err)
		}
		if err := fl.s.DeviceReportsAgent(ctx, c.ID, "100000001", "004"); err != nil {
			t.Fatal(err)
		}
		fl.now = fl.now.Add(AgentSyncEvery)
		fl.sync(c)
		if a := fl.agent(c, "003"); a.DeviceID != "100000002" || a.LinkKind != LinkRegistered {
			t.Errorf("registered: %+v", a)
		}
		if a := fl.agent(c, "004"); a.DeviceID != "100000001" || a.LinkKind != LinkReported {
			t.Errorf("reported beats the labels: %+v", a)
		}
		// Without the report, 002 disconnects: the connected 001 wins
		_ = fl.s.DeviceReportsAgent(ctx, c.ID, "100000001", "")
		f.set(active("001", "x1", ""), Agent{ID: "002", Name: "x2", Status: "disconnected"}, active("003", "x3", ""), active("004", "x4", ""))
		fl.now = fl.now.Add(AgentSyncEvery)
		fl.sync(c)
		if a := fl.agent(c, "001"); a.DeviceID != "100000001" || a.LinkKind != LinkLabel {
			t.Errorf("connected agent of two with one label: %+v", a)
		}
		if a := fl.agent(c, "004"); a.DeviceID != "" {
			t.Errorf("report withdrawn: %+v", a)
		}
	})
}

// A link survives a new registration of the agent (a new id) only when
// the new agent's label proves it; a person's link doesn't carry over,
// the new agent gets a suggestion.
func TestLinkSurvivesReRegistrationOnlyByLabel(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "pc-01", "", "")
		fl.device("100000002", "pc-02", "", "")
		c, f := fl.connection(ScopeServer, "", active("001", "pc-01", ""), active("002", "pc-02", ""))
		f.labels["001"] = map[string]string{LabelDeviceID: "100000001"}
		fl.sync(c)
		if _, err := fl.s.Confirm(t.Context(), c.ID, []Pair{{"002", "100000002"}}, "admin"); err != nil {
			t.Fatal(err)
		}
		if a := fl.agent(c, "002"); a.LinkKind != LinkConfirmed {
			t.Fatalf("confirmed: %+v", a)
		}
		// Both are registered again under new ids; 011 carries the label
		f.set(active("011", "pc-01", ""), active("012", "pc-02", ""))
		f.labels["011"] = map[string]string{LabelDeviceID: "100000001"}
		fl.now = fl.now.Add(AgentSyncEvery)
		fl.sync(c)
		if a := fl.agent(c, "011"); a.DeviceID != "100000001" || a.LinkKind != LinkLabel {
			t.Errorf("new id with the label: %+v", a)
		}
		if a := fl.agent(c, "012"); a.DeviceID != "" {
			t.Errorf("new id without a proof took the person's link: %+v", a)
		}
		if st := fl.suggestions(c)["012>100000002"]; st != "open" {
			t.Errorf("new id has no suggestion: %v", fl.suggestions(c))
		}
	})
}

// Suggestions never link by themselves and never cross the scope: two
// organizations with machines of the same name each get only their own.
// Two candidates both wait for a person.
func TestSuggestionsNeverLinkAndNeverCrossOrganizations(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "PC-01.acme.local", "203.0.113.5:4000", "acme")
		fl.device("100000002", "pc-01", "198.51.100.9:4000", "globex")
		fl.device("100000003", "pc-01", "", "globex")
		agents := []Agent{active("001", "pc-01", "203.0.113.5")}
		acme, _ := fl.connection(ScopeOrganization, "acme", agents...)
		res := fl.sync(acme)
		if res.Linked != 0 || fl.agent(acme, "001").DeviceID != "" {
			t.Fatalf("a suggestion was applied: %+v", res)
		}
		if got := fl.suggestions(acme); len(got) != 1 || got["001>100000001"] != "open" {
			t.Errorf("acme's suggestions: %v", got)
		}
		list, err := fl.s.Suggestions(t.Context(), acme.ID, "", 0, 0)
		if err != nil || len(list.Suggestions) != 1 {
			t.Fatalf("list: %+v %v", list, err)
		}
		if sg := list.Suggestions[0]; sg.Score != ShortNameScore+AddressScore || strings.Join(sg.Reasons, ",") != "short_name,address" ||
			sg.OrgID != "acme" || sg.Candidates != 1 || sg.DeviceName != "PC-01.acme.local" {
			t.Errorf("acme's suggestion: %+v", sg)
		}

		globex, _ := fl.connection(ScopeOrganization, "globex", agents...)
		fl.sync(globex)
		got := fl.suggestions(globex)
		if len(got) != 2 || got["001>100000002"] != "open" || got["001>100000003"] != "open" {
			t.Errorf("globex's suggestions: %v", got)
		}
		if fl.agent(globex, "001").DeviceID != "" {
			t.Error("two candidates linked by themselves")
		}
		list, _ = fl.s.Suggestions(t.Context(), globex.ID, "", 0, 0)
		for _, sg := range list.Suggestions {
			if sg.Candidates != 2 || sg.OrgID != "globex" {
				t.Errorf("globex suggestion: %+v", sg)
			}
		}
		// Many syncs later nothing linked by itself
		for range 3 {
			fl.now = fl.now.Add(AgentSyncEvery)
			fl.sync(globex)
		}
		if fl.agent(globex, "001").DeviceID != "" {
			t.Error("suggestion applied by a later sync")
		}
	})
}

// Bulk confirm links each pair on its own: a conflict (the device of
// another pair in the same request, or an agent linked meanwhile) leaves
// the rest done. A rejected suggestion stays rejected; unlinking a proven
// link keeps it unlinked.
func TestBulkConfirmWithAConflictRejectAndUnlink(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "pc-01", "", "acme")
		fl.device("100000002", "pc-02", "", "acme")
		fl.device("100000003", "pc-03", "", "acme")
		c, f := fl.connection(ScopeServer, "", active("001", "pc-01", ""), active("002", "pc-02", ""), active("003", "pc-03", ""),
			active("004", "pc-01", ""), active("005", "pc-05", ""))
		f.labels["005"] = map[string]string{LabelDeviceID: "100000003"}
		fl.sync(c)
		ctx := t.Context()
		out, err := fl.s.Confirm(ctx, c.ID, []Pair{{"001", "100000001"}, {"004", "100000001"}, {"002", "100000002"}, {"003", "100000003"}, {"002", "999"}}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, o := range out {
			got = append(got, o.AgentID+":"+o.Outcome)
		}
		// 004 and 001 both suggested pc-01: the second conflicts; 003's
		// device is linked to 005 by its label, so no suggestion was open
		if strings.Join(got, ",") != "001:confirmed,004:conflict,002:confirmed,003:not_found,002:not_found" {
			t.Errorf("outcomes: %v", got)
		}
		if a := fl.agent(c, "001"); a.DeviceID != "100000001" || a.LinkKind != LinkConfirmed || a.LinkedBy != "admin" || a.OrgID != "acme" {
			t.Errorf("001: %+v", a)
		}
		// Reject 003's suggestion for pc-03 once 005 is unlinked
		if _, was, err := fl.s.Unlink(ctx, c.ID, "005", "admin"); err != nil || was != "100000003" {
			t.Fatalf("unlink: %q %v", was, err)
		}
		fl.now = fl.now.Add(AgentSyncEvery)
		fl.sync(c)
		if a := fl.agent(c, "005"); a.DeviceID != "" || a.RefusedProof != "label:100000003" {
			t.Errorf("an unlinked label came back: %+v", a)
		}
		if st := fl.suggestions(c)["003>100000003"]; st != "open" {
			t.Fatalf("pc-03 is free again, 003 should be suggested: %v", fl.suggestions(c))
		}
		out, _ = fl.s.Reject(ctx, c.ID, []Pair{{"003", "100000003"}}, "admin")
		if out[0].Outcome != "rejected" {
			t.Errorf("reject: %+v", out)
		}
		for range 2 {
			fl.now = fl.now.Add(AgentSyncEvery)
			fl.sync(c)
		}
		if st := fl.suggestions(c)["003>100000003"]; st != "rejected" {
			t.Errorf("rejected suggestion: %q", st)
		}
		if _, err := fl.s.Confirm(ctx, c.ID, []Pair{{"003", "100000003"}}, "admin"); err != nil {
			t.Fatal(err)
		}
		if fl.agent(c, "003").DeviceID != "" {
			t.Error("a rejected suggestion was confirmed")
		}
		// A manual link to a device another agent holds is a conflict; to a
		// device of no scope it is refused
		if _, err := fl.s.Link(ctx, c.ID, "004", "100000001", "admin"); !errors.Is(err, ErrLinkConflict) {
			t.Errorf("manual link to a taken device: %v", err)
		}
		if _, err := fl.s.Link(ctx, c.ID, "004", "123", "admin"); !errors.Is(err, ErrDeviceNotVisible) {
			t.Errorf("manual link to an unknown device: %v", err)
		}
		if a, err := fl.s.Link(ctx, c.ID, "004", "100000003", "admin"); err != nil || a.LinkKind != LinkManual {
			t.Errorf("manual link: %+v %v", a, err)
		}
	})
}

// The coverage numbers of a hand-made fleet, per connection and per
// organization.
func TestCoverageNumbers(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		fl.device("100000001", "acme-1", "", "acme")
		fl.device("100000002", "acme-2", "", "acme")
		fl.device("100000003", "acme-3", "", "acme")
		fl.device("100000004", "globex-1", "", "globex")
		fl.device("100000005", "loose-1", "", "")
		fl.device("100000006", "gone-1", "", "acme")
		fl.exec(db.Pick(`UPDATE peers SET soft_deleted = 1 WHERE id = '100000006'`, `UPDATE peers SET soft_deleted = TRUE WHERE id = '100000006'`))
		old := active("002", "acme-2", "")
		old.Version = "Wazuh v4.10.5"
		disc1 := Agent{ID: "003", Name: "x3", Status: "disconnected", Version: "Wazuh v4.14.11", LastKeepAlive: "2027-01-10T00:00:00+00:00"}
		disc2 := Agent{ID: "004", Name: "globex-1", Status: "disconnected", Version: "Wazuh v4.9.0", LastKeepAlive: "2027-01-12T00:00:00+00:00"}
		c, f := fl.connection(ScopeServer, "", active("001", "acme-1", ""), old, disc1, disc2,
			Agent{ID: "005", Name: "x5", Status: "never_connected"}, Agent{ID: "006", Name: "x6", Status: "pending"})
		f.labels["001"] = map[string]string{LabelDeviceID: "100000001"}
		f.labels["002"] = map[string]string{LabelDeviceID: "100000002"}
		fl.sync(c)
		// 004 is disconnected, so its label can't be read: link it by hand
		if _, err := fl.s.Link(t.Context(), c.ID, "004", "100000004", "admin"); err != nil {
			t.Fatal(err)
		}
		cov, err := fl.s.Coverage(t.Context(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if cov.Devices != 5 || cov.DevicesWithoutAgent != 2 || cov.Agents != 7 || cov.AgentsWithoutDevice != 4 || cov.Active != 3 ||
			cov.Disconnected != 2 || cov.Pending != 1 || cov.NeverConnected != 1 || cov.Outdated != 2 || cov.ManagerVersion != "4.14.11" ||
			int64(cov.DisconnectedSince) != time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC).UnixMilli() || cov.ManagerAgentID != "000" ||
			cov.LastSyncOKAt == 0 || !cov.LastSyncComplete {
			t.Errorf("coverage: %+v", cov.CoverageNumbers)
			t.Logf("all: %+v", cov)
		}
		byOrg := map[string]OrgCoverage{}
		for _, o := range cov.Organizations {
			byOrg[o.OrgID] = o
		}
		if a := byOrg["acme"]; a.Devices != 3 || a.DevicesWithoutAgent != 1 || a.Agents != 2 || a.AgentsWithoutDevice != 0 || a.Outdated != 1 {
			t.Errorf("acme: %+v", a)
		}
		if g := byOrg["globex"]; g.Devices != 1 || g.DevicesWithoutAgent != 0 || g.Agents != 1 || g.Disconnected != 1 || g.Outdated != 1 {
			t.Errorf("globex: %+v", g)
		}
		if n := byOrg[""]; n.Devices != 1 || n.DevicesWithoutAgent != 1 || n.Agents != 4 || n.AgentsWithoutDevice != 4 || n.NeverConnected != 1 || n.Pending != 1 {
			t.Errorf("no organization: %+v", n)
		}
		list, err := fl.s.Agents(t.Context(), c.ID, AgentFilter{Outdated: true})
		if err != nil || list.Total != 2 {
			t.Errorf("outdated filter: %+v %v", list, err)
		}
		list, _ = fl.s.Agents(t.Context(), c.ID, AgentFilter{Linked: "no", Status: []string{"disconnected"}})
		if list.Total != 1 || list.Agents[0].AgentID != "003" {
			t.Errorf("unlinked disconnected: %+v", list)
		}
		devs, err := fl.s.DeviceAgents(t.Context(), "100000004")
		if err != nil || len(devs) != 1 || devs[0].AgentID != "004" || !devs[0].Outdated || devs[0].LinkKind != LinkManual {
			t.Errorf("device agents: %+v %v", devs, err)
		}
	})
}

// The label reads of one sync stay within half the connection's budget
// for the time between two syncs; the rest wait for the next sync, and a
// read label is read again only after LabelRecheck.
func TestLabelReadsStayWithinTheBudget(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		var agents []Agent
		for i := range 30 {
			id := string(rune('0'+i/100)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10+0))
			agents = append(agents, active("1"+id, "h"+id, ""))
		}
		c, f := fl.connection(ScopeServer, "", agents...)
		f.pageSize = 500
		budget := 4
		if _, _, err := fl.s.Update(t.Context(), c.ID, Input{Budget: &budget}); err != nil {
			t.Fatal(err)
		}
		res := fl.sync(c)
		if res.LabelsRead != 10 || res.LabelsLeft != 20 || res.Requests != 11 {
			t.Errorf("first: %+v", res)
		}
		fl.now = fl.now.Add(AgentSyncEvery)
		res = fl.sync(c)
		fl.now = fl.now.Add(AgentSyncEvery)
		res2 := fl.sync(c)
		fl.now = fl.now.Add(AgentSyncEvery)
		res3 := fl.sync(c)
		if res.LabelsRead != 10 || res2.LabelsRead != 10 || res3.LabelsRead != 0 || res3.Requests != 1 {
			t.Errorf("later: %+v %+v %+v", res, res2, res3)
		}
		fl.now = fl.now.Add(LabelRecheck)
		if res := fl.sync(c); res.LabelsRead != 10 {
			t.Errorf("after the recheck time: %+v", res)
		}
	})
}
