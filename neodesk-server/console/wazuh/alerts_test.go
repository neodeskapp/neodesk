package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// fakeIndexer is a Wazuh indexer's alerts index: it answers Alerts as
// the 4.x search does (time range, level, search_after, size), from
// alerts the test adds, and can fail, stall or answer too much.
type fakeIndexer struct {
	*fakeAgents
	mu     sync.Mutex
	alerts []AlertDoc
	// hidden are alerts the indexer has not taken in yet
	hidden map[string]bool
	// failNext fails that many requests as an unreachable indexer
	failNext int
	// tooLarge answers KindTooLarge for a page that would hold one of
	// these alert ids, unless the shape reads less than the one named
	tooLarge map[string]AlertShape
	// ignoreAfter answers the first page again and again
	ignoreAfter bool
	// mangle changes a page before it is answered
	mangle func(q AlertQuery, p *AlertPage)
	// before runs at the start of every request, outside the lock
	before  func(q AlertQuery)
	queries []AlertQuery
}

func (f *fakeIndexer) Alerts(ctx context.Context, q AlertQuery) (*AlertPage, error) {
	countRequest(ctx)
	if f.before != nil {
		f.before(q)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
	if f.failNext > 0 {
		f.failNext--
		return nil, &RequestError{Target: TargetIndexer, Kind: KindUnreachable, Message: "connection refused"}
	}
	list := append([]AlertDoc{}, f.alerts...)
	sort.Slice(list, func(i, j int) bool { return list[i].Pos.Less(list[j].Pos) })
	p := &AlertPage{}
	for _, a := range list {
		if f.hidden[a.Pos.Manager+"/"+a.Pos.ID] {
			continue
		}
		level, ok := jsonInt(a.Level)
		if a.Pos.TimeMS < q.From.UnixMilli() || a.Pos.TimeMS > q.To.UnixMilli() || (ok && int(level) < q.MinLevel) {
			continue
		}
		if q.After != nil && !f.ignoreAfter && !q.After.Less(a.Pos) {
			continue
		}
		if len(p.Alerts) == q.Size {
			break
		}
		if shape, ok := f.tooLarge[a.Pos.ID]; ok && q.Shape < shape {
			return nil, &RequestError{Target: TargetIndexer, Kind: KindTooLarge, Message: "the answer is larger than NeoDesk reads."}
		}
		switch q.Shape {
		case AlertLight:
			a.Data, a.Description = nil, nil
		case AlertKeyOnly:
			a = AlertDoc{Pos: a.Pos}
		}
		p.Alerts = append(p.Alerts, a)
	}
	if f.mangle != nil {
		f.mangle(q, p)
	}
	return p, nil
}

func (f *fakeIndexer) add(docs ...AlertDoc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts = append(f.alerts, docs...)
}

func (f *fakeIndexer) show(manager, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.hidden, manager+"/"+id)
}

func raw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// alertDoc is an alert as Wazuh writes it: time, manager, id, agent,
// rule level and id, a description and groups.
func alertDoc(at time.Time, manager, id, agent string, level int, rule string, groups ...string) AlertDoc {
	if len(groups) == 0 {
		groups = []string{"syslog", "sshd", "authentication_failed"}
	}
	return AlertDoc{Pos: AlertPos{TimeMS: at.UnixMilli(), Manager: manager, ID: id}, Index: "wazuh-alerts-4.x-2027.01.15",
		DocID: "doc" + strings.ReplaceAll(id, ".", ""),
		Time:  raw(at.UTC().Format("2006-01-02T15:04:05.000+0000")), AgentID: raw(agent), AgentName: raw("pc-" + agent),
		Level: raw(level), RuleID: raw(rule), Description: raw("sshd: authentication failed."), Groups: raw(groups),
		MITRE: raw([]string{"T1110.001", "T1021.004"}), Data: raw(map[string]any{"srcip": "198.51.100.7", "dstuser": "root"})}
}

// alertFleet is a fleet with an alert connection: an indexer login and
// the import switched on.
type alertFleet struct {
	*fleet
	c   *Connection
	idx *fakeIndexer
}

func newAlertFleet(t *testing.T, db *store.DB, scope, org string) *alertFleet {
	t.Helper()
	fl := newFleet(t, db)
	in := Input{Name: ptr("Wazuh " + scope + org), APIURL: ptr("https://wazuh.example.org:55000"), Scope: ptr(scope),
		IndexerURL: ptr("https://wazuh.example.org:9200"), IndexerUser: ptr("neodesk"), IndexerPassword: ptr("Idx-Secr3t.")}
	if org != "" {
		in.OrgID = ptr(org)
	}
	c, err := fl.s.Create(t.Context(), in, "test")
	if err != nil {
		t.Fatal(err)
	}
	fl.fakes[c.ID] = newFakeAgents()
	idx := &fakeIndexer{fakeAgents: fl.fakes[c.ID], hidden: map[string]bool{}, tooLarge: map[string]AlertShape{}}
	af := &alertFleet{fleet: fl, c: c, idx: idx}
	fl.s.clientFor = func(c *Connection) (Client, error) {
		if c.ID != af.c.ID {
			return nil, errors.New("no fake for " + c.ID)
		}
		return idx, nil
	}
	return af
}

func (af *alertFleet) switchOn(backfill int) {
	af.t.Helper()
	c, _, err := af.s.UpdateAlertImport(af.t.Context(), af.c.ID, AlertImportInput{Enabled: ptr(true), BackfillHours: ptr(backfill)})
	if err != nil {
		af.t.Fatal(err)
	}
	af.c = c
}

func (af *alertFleet) poll() *AlertPollResult {
	af.t.Helper()
	res, err := af.s.PollAlertsNow(af.t.Context(), af.c.ID)
	if err != nil {
		af.t.Fatal(err)
	}
	af.now = af.now.Add(AlertPollEvery)
	return res
}

func (af *alertFleet) rows() []*AlertRow {
	af.t.Helper()
	rows, err := af.s.queryAlerts(af.t.Context(), `connection_id = ? ORDER BY time_ms, manager, alert_id`, af.c.ID)
	if err != nil {
		af.t.Fatal(err)
	}
	return rows
}

func (af *alertFleet) cursor() *cursor {
	af.t.Helper()
	cur, err := loadCursor(af.t.Context(), af.db, af.c.ID)
	if err != nil {
		af.t.Fatal(err)
	}
	return cur
}

func withPageSize(t *testing.T, n int) {
	old := alertPageSize
	alertPageSize = n
	t.Cleanup(func() { alertPageSize = old })
}

func keyOf(a *AlertRow) string { return a.Manager + "/" + a.AlertID }

// Paging with search_after goes across alerts of the same millisecond:
// 25 alerts in 5 milliseconds, on two managers, read in pages of 4 with
// a budget of one request a poll, each once, in order.
func TestAlertPollPagesAcrossEqualTimes(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		withPageSize(t, 4)
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 1 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll() // the cursor starts now
		base := af.now
		for i := range 25 {
			manager := []string{"master", "worker"}[i%2]
			id := fmt.Sprintf("%d.%d", base.Unix(), 1000+i)
			af.idx.add(alertDoc(base.Add(time.Duration(i/5)*time.Millisecond), manager, id, strconv.Itoa(100+i), 10, "5760"))
		}
		polls := 0
		for ; polls < 20; polls++ {
			res := af.poll()
			if res.Error != "" {
				t.Fatalf("poll %d: %s", polls, res.Error)
			}
			if res.Requests > 1 {
				t.Fatalf("poll %d sent %d requests over a budget share of 1", polls, res.Requests)
			}
			if res.CaughtUp {
				break
			}
			if !res.Behind {
				t.Fatalf("poll %d neither caught up nor behind: %+v", polls, res)
			}
		}
		if polls < 6 {
			t.Errorf("caught up after %d polls of one page of 4: the share was not kept", polls)
		}
		got := map[string]bool{}
		rows := af.rows()
		for _, r := range rows {
			if got[keyOf(r)] {
				t.Errorf("%s twice", keyOf(r))
			}
			got[keyOf(r)] = true
		}
		if len(rows) != 25 {
			t.Errorf("%d rows, want 25", len(rows))
		}
	})
}

// The overlap reads the last two minutes again: what was read changes
// nothing, an alert the indexer took in late is kept, and the walk over
// the overlap doesn't read it again in the next poll's main walk.
func TestAlertOverlapKeepsLateAlertsAndNoDuplicates(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.switchOn(0)
		af.poll()
		t0 := af.now
		af.idx.add(alertDoc(t0.Add(time.Second), "master", "1.1", "001", 10, "5760"),
			alertDoc(t0.Add(3*time.Second), "master", "1.3", "002", 10, "5760"))
		// 1.2 is older than 1.3 but the indexer takes it in later
		af.idx.add(alertDoc(t0.Add(2*time.Second), "master", "1.2", "003", 12, "5712"))
		af.idx.hidden["master/1.2"] = true
		res := af.poll()
		if res.New != 2 || res.Duplicates != 2 || !res.CaughtUp {
			t.Fatalf("first: %+v", res)
		}
		// Nothing new: the overlap is read again, nothing changes
		res = af.poll()
		if res.New != 0 || res.Duplicates != 2 || res.Error != "" {
			t.Fatalf("again: %+v", res)
		}
		af.idx.show("master", "1.2")
		res = af.poll()
		if res.New != 1 || res.Error != "" {
			t.Fatalf("late: %+v", res)
		}
		rows := af.rows()
		if len(rows) != 3 || keyOf(rows[1]) != "master/1.2" || rows[1].Level != 12 {
			t.Fatalf("rows: %v", rows)
		}
		res = af.poll()
		if res.New != 0 || len(af.rows()) != 3 {
			t.Fatalf("after the late one: %+v", res)
		}
	})
}

// The cursor survives an indexer that is down: the polls fail and say
// so, nothing moves, and the alerts of the outage are read once when it
// is back.
func TestAlertCursorAcrossIndexerRestart(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.switchOn(0)
		af.poll()
		t0 := af.now
		af.idx.add(alertDoc(t0.Add(time.Second), "master", "2.1", "001", 10, "5760"))
		if res := af.poll(); res.New != 1 {
			t.Fatalf("before: %+v", res)
		}
		before := af.cursor().Pos
		af.idx.failNext = 3
		for i := range 10 {
			af.idx.add(alertDoc(t0.Add(time.Duration(10+i)*time.Second), "master", fmt.Sprintf("2.%d", 10+i), "002", 10, strconv.Itoa(5700+i)))
		}
		for range 3 {
			res := af.poll()
			if res.Error == "" || res.New != 0 {
				t.Fatalf("down: %+v", res)
			}
		}
		st, _ := af.s.AlertImportOf(t.Context(), af.c)
		if st.State != "failing" || af.cursor().Pos != before {
			t.Fatalf("while down: %+v, cursor %+v", st, af.cursor().Pos)
		}
		res := af.poll()
		if res.New != 10 || res.Error != "" || !res.CaughtUp {
			t.Fatalf("back: %+v", res)
		}
		if res := af.poll(); res.New != 0 || res.Duplicates == 0 {
			t.Fatalf("after: %+v", res)
		}
		if n := len(af.rows()); n != 11 {
			t.Errorf("%d rows, want 11", n)
		}
		st, _ = af.s.AlertImportOf(t.Context(), af.c)
		if st.State != "ok" || st.Imported != 11 {
			t.Errorf("state: %+v", st)
		}
	})
}

// A poll that lost its claim to another instance in the middle of a
// page writes nothing: the other instance read the page, and the first
// one's write is refused, so nothing is kept twice and the cursor is the
// second's.
func TestAlertPollThatLostItsClaimWritesNothing(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		withPageSize(t, 3)
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll()
		t0 := af.now
		for i := range 7 {
			af.idx.add(alertDoc(t0.Add(time.Duration(i)*time.Second), "master", fmt.Sprintf("3.%d", i), strconv.Itoa(100+i), 10, "5760"))
		}
		started, release := make(chan struct{}), make(chan struct{})
		var first sync.Mutex
		blocked := false
		af.idx.before = func(q AlertQuery) {
			first.Lock()
			if blocked {
				first.Unlock()
				return
			}
			blocked = true
			first.Unlock()
			close(started)
			<-release
		}
		done := make(chan *AlertPollResult)
		go func() {
			res, err := af.s.PollAlertsNow(context.Background(), af.c.ID)
			if err != nil {
				t.Error(err)
			}
			done <- res
		}()
		<-started
		// The first poll's claim runs out; another instance takes over
		af.exec(`UPDATE wazuh_syncs SET claim_until_ms = 1 WHERE connection_id = ? AND kind = ?`, af.c.ID, SyncAlerts)
		second, err := af.s.PollAlertsNow(t.Context(), af.c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if second.New != 7 || !second.CaughtUp {
			t.Fatalf("second: %+v", second)
		}
		close(release)
		res := <-done
		if res.Error != errSuperseded.Error() || res.New != 0 {
			t.Fatalf("first: %+v", res)
		}
		if n := len(af.rows()); n != 7 {
			t.Errorf("%d rows, want 7", n)
		}
		if pos := af.cursor().Pos; pos.ID != "3.6" {
			t.Errorf("cursor at %+v", pos)
		}
	})
}

// Wazuh's alert id repeats across a cluster's nodes: the same id from
// two managers is two alerts.
func TestAlertKeyIsManagerAndID(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.switchOn(0)
		af.poll()
		t0 := af.now
		af.idx.add(alertDoc(t0.Add(time.Second), "master", "1733500000.4711", "001", 10, "5760"),
			alertDoc(t0.Add(time.Second), "worker-1", "1733500000.4711", "002", 10, "5760"))
		if res := af.poll(); res.New != 2 {
			t.Fatalf("poll: %+v", res)
		}
		rows := af.rows()
		if len(rows) != 2 || rows[0].Manager == rows[1].Manager || rows[0].AlertID != rows[1].AlertID {
			t.Fatalf("rows: %v", rows)
		}
	})
}

// A storm of one rule on one agent is one row: alerts at most a minute
// apart join it, for at most ten minutes; a pause of more than a minute,
// another rule or another agent starts a row of its own.
func TestAlertStormCollapses(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll()
		t0 := af.now
		id := 0
		next := func(at time.Time, agent, rule string) AlertDoc {
			id++
			return alertDoc(at, "master", fmt.Sprintf("4.%d", id), agent, 10, rule)
		}
		// 50 alerts in 25 s: one storm
		for i := range 50 {
			af.idx.add(next(t0.Add(time.Duration(i)*500*time.Millisecond), "001", "5760"))
		}
		// the same rule on another agent, another rule on the same agent
		af.idx.add(next(t0.Add(time.Second), "002", "5760"), next(t0.Add(time.Second), "001", "5712"))
		// 70 s after the storm's last alert: a new row
		af.idx.add(next(t0.Add(25*time.Second+70*time.Second), "001", "5760"))
		res := af.poll()
		if res.New != 4 || res.Collapsed != 49 {
			t.Fatalf("poll: %+v", res)
		}
		var storm *AlertRow
		for _, r := range af.rows() {
			if r.AgentID == "001" && r.RuleID == "5760" && r.Count > 1 {
				storm = r
			}
		}
		if storm == nil || storm.Count != 50 || storm.FirstMS != t0.UnixMilli() || storm.LastMS != t0.Add(24500*time.Millisecond).UnixMilli() ||
			storm.AlertID != "4.1" {
			t.Fatalf("storm: %+v", storm)
		}
		// A steady storm: one alert every 30 s for 15 minutes is two rows,
		// each at most ten minutes long
		af.now = af.now.Add(time.Hour)
		start := af.now
		for i := range 31 {
			af.idx.add(next(start.Add(time.Duration(i)*30*time.Second), "009", "5760"))
		}
		af.now = start.Add(20 * time.Minute)
		af.poll()
		var rows []*AlertRow
		for _, r := range af.rows() {
			if r.AgentID == "009" {
				rows = append(rows, r)
			}
		}
		if len(rows) != 2 || rows[0].Count != 21 || rows[1].Count != 10 || rows[0].LastMS-rows[0].FirstMS > StormSpan.Milliseconds() {
			for _, r := range rows {
				t.Logf("row %d: count %d, %d..%d", r.ID, r.Count, r.FirstMS, r.LastMS)
			}
			t.Fatalf("steady storm: %d rows", len(rows))
		}
	})
}

// Every member of an alert is bounded: a huge description is cut, huge
// data is cut to 4 KB and marked, wrong types are left out and counted,
// a level that is no level skips the alert, and the poll goes on.
func TestAlertMembersAreBounded(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.switchOn(0)
		af.poll()
		t0 := af.now
		huge := alertDoc(t0.Add(time.Second), "master", "5.1", "001", 10, "5760")
		huge.Description = raw(strings.Repeat("A\x00B ", 100_000))
		bigData := map[string]any{}
		for i := range 500 {
			bigData[fmt.Sprintf("k%03d", i)] = strings.Repeat("x", 10_000)
		}
		bigData["nested"] = map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{"e": map[string]any{"f": 1}}}}}}
		huge.Data = raw(bigData)
		wrong := alertDoc(t0.Add(2*time.Second), "master", "5.2", "002", 10, "5760")
		wrong.AgentID, wrong.AgentName = raw(17), raw(map[string]any{"x": 1})
		wrong.Groups = raw([]any{"sshd", 5, "has space", strings.Repeat("g", 300)})
		wrong.MITRE = raw("T1110; DROP TABLE")
		wrong.RuleID = raw(5712)
		wrong.Data = raw([]any{"not", "an", "object"})
		noLevel := alertDoc(t0.Add(3*time.Second), "master", "5.3", "003", 10, "5760")
		noLevel.Level = raw("high")
		badLevel := alertDoc(t0.Add(4*time.Second), "master", "5.4", "003", 99, "5760")
		after := alertDoc(t0.Add(5*time.Second), "master", "5.5", "004", 10, "5760")
		af.idx.add(huge, wrong, noLevel, badLevel, after)
		res := af.poll()
		if res.New != 3 || res.Skipped != 2 || res.Error != "" || !res.CaughtUp {
			t.Fatalf("poll: %+v", res)
		}
		rows := map[string]*AlertRow{}
		for _, r := range af.rows() {
			rows[r.AlertID] = r
		}
		h := rows["5.1"]
		if len([]rune(h.Description)) > maxDescription || strings.ContainsAny(h.Description, "\x00 ") || len(h.Data) > MaxAlertData ||
			!strings.Contains(h.Data, `"_truncated":true`) || !json.Valid([]byte(h.Data)) {
			t.Errorf("huge: description %d runes, data %d bytes: %.200s", len([]rune(h.Description)), len(h.Data), h.Data)
		}
		w := rows["5.2"]
		if w.AgentID != "" || w.AgentName != "" || strings.Join(w.Groups, ",") != "sshd" || len(w.MITRE) != 0 || w.RuleID != "5712" ||
			w.Data != "" || w.Hidden < 5 {
			t.Errorf("wrong types: %+v", w)
		}
		if rows["5.5"] == nil || af.cursor().Pos.ID != "5.5" {
			t.Errorf("the poll did not go past the skipped alerts: cursor %+v", af.cursor().Pos)
		}
	})
}

// An alert too large to read whole is read with smaller pages, then
// without its data, then by its position alone: the poll passes it and
// never asks for it again and again.
func TestAlertTooLargeIsPassedByItsPosition(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		withPageSize(t, 8)
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll()
		t0 := af.now
		for i := range 6 {
			af.idx.add(alertDoc(t0.Add(time.Duration(i)*time.Second), "master", fmt.Sprintf("6.%d", i), strconv.Itoa(100+i), 10, "5760"))
		}
		af.idx.tooLarge["6.2"] = AlertLight   // its data is too large
		af.idx.tooLarge["6.4"] = AlertKeyOnly // everything but its place is
		res := af.poll()
		if res.Error != "" || !res.CaughtUp || res.New != 5 || res.Skipped != 1 {
			t.Fatalf("poll: %+v", res)
		}
		rows := map[string]*AlertRow{}
		for _, r := range af.rows() {
			rows[r.AlertID] = r
		}
		if rows["6.2"] == nil || rows["6.2"].Data != "" || rows["6.4"] != nil || rows["6.5"] == nil {
			t.Errorf("rows: %v", rows)
		}
	})
}

// An indexer that answers the same page whatever the position, more
// alerts than asked for, or alerts outside the time asked for stops the
// poll with an error: the cursor doesn't move, nothing loops.
func TestAlertHostileIndexerStopsThePoll(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(af *alertFleet, t0 time.Time)
	}{
		{"same page forever", func(af *alertFleet, t0 time.Time) { af.idx.ignoreAfter = true }},
		{"more than asked", func(af *alertFleet, t0 time.Time) {
			af.idx.mangle = func(q AlertQuery, p *AlertPage) {
				for len(p.Alerts) <= q.Size {
					p.Alerts = append(p.Alerts, alertDoc(t0.Add(time.Hour), "master", "9."+strconv.Itoa(len(p.Alerts)), "001", 10, "1"))
				}
			}
		}},
		{"in the future", func(af *alertFleet, t0 time.Time) {
			af.idx.mangle = func(q AlertQuery, p *AlertPage) {
				p.Alerts = append(p.Alerts, alertDoc(t0.Add(24*time.Hour), "master", "9.9", "001", 10, "1"))
			}
		}},
		{"in the far past", func(af *alertFleet, t0 time.Time) {
			af.idx.mangle = func(q AlertQuery, p *AlertPage) {
				p.Alerts = append([]AlertDoc{alertDoc(time.Unix(1, 0), "master", "0.1", "001", 10, "1")}, p.Alerts...)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
				withPageSize(t, 2)
				af := newAlertFleet(t, db, ScopeServer, "")
				af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
				af.switchOn(0)
				af.poll()
				t0 := af.now
				for i := range 5 {
					af.idx.add(alertDoc(t0.Add(time.Duration(i)*time.Second), "master", fmt.Sprintf("7.%d", i), strconv.Itoa(100+i), 10, strconv.Itoa(i)))
				}
				if res := af.poll(); res.Error != "" || res.New != 5 {
					t.Fatalf("before: %+v", res)
				}
				before := af.cursor().Pos
				af.idx.add(alertDoc(t0.Add(10*time.Second), "master", "7.10", "001", 10, "10"),
					alertDoc(t0.Add(11*time.Second), "master", "7.11", "001", 10, "11"), alertDoc(t0.Add(12*time.Second), "master", "7.12", "001", 10, "12"))
				tc.set(af, t0)
				res := af.poll()
				if res.Error == "" || res.Requests > 20 {
					t.Fatalf("poll: %+v", res)
				}
				if af.cursor().Pos != before {
					t.Errorf("cursor moved to %+v", af.cursor().Pos)
				}
			})
		})
	}
}

// The first poll after a switch-on reads from then on, or 24 hours back
// when asked; switching off and on again starts afresh from that time.
func TestAlertSwitchOnStartsNowOrBackfills(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		t0 := af.now
		af.idx.add(alertDoc(t0.Add(-time.Hour), "master", "8.1", "001", 10, "5760"))
		if _, err := af.s.PollAlertsNow(t.Context(), af.c.ID); !errors.Is(err, ErrAlertsOff) {
			t.Fatalf("off: %v", err)
		}
		// An alert a minute before the switch-on: never read, also not by
		// the overlap's walk of the polls after it
		af.idx.add(alertDoc(t0.Add(-time.Minute), "master", "8.0", "001", 10, "5760"))
		af.switchOn(0)
		for range 3 {
			if res := af.poll(); res.New != 0 {
				t.Fatalf("from now: %+v", res)
			}
		}
		af.idx.add(alertDoc(af.now.Add(time.Second), "master", "8.2", "001", 10, "5760"))
		if res := af.poll(); res.New != 1 {
			t.Fatalf("new: %+v", res)
		}
		// off, an alert meanwhile, on with a backfill of 24 hours
		if _, _, err := af.s.UpdateAlertImport(t.Context(), af.c.ID, AlertImportInput{Enabled: ptr(false)}); err != nil {
			t.Fatal(err)
		}
		af.idx.add(alertDoc(af.now.Add(time.Second), "master", "8.3", "001", 10, "5761"))
		af.now = af.now.Add(time.Hour)
		af.switchOn(24)
		res := af.poll()
		// 8.0 and 8.1 from before the first switch-on and 8.3 from while
		// it was off; 8.2 was read before
		if res.New != 3 || len(af.rows()) != 4 {
			t.Fatalf("backfill: %+v", res)
		}
		// Backfilled alerts are kept, not raised
		for _, r := range af.rows() {
			if r.RaiseState == RaisePending {
				t.Errorf("%s waits for the rules", r.AlertID)
			}
		}
	})
}

// The poller keeps to its share of the budget and says it is behind;
// the lag grows while it is, and is small once it caught up.
func TestAlertPollKeepsItsBudgetShareAndReportsLag(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		withPageSize(t, 2)
		af := newAlertFleet(t, db, ScopeServer, "")
		if got := alertPages(af.c); got != 2 {
			t.Fatalf("share of 30 a minute: %d requests a poll", got)
		}
		af.switchOn(0)
		af.poll()
		t0 := af.now
		for i := range 30 {
			af.idx.add(alertDoc(t0.Add(time.Duration(i)*time.Second), "master", fmt.Sprintf("9.%d", i), strconv.Itoa(100+i), 10, "5760"))
		}
		res := af.poll()
		if res.Requests != 2 || !res.Behind || res.CaughtUp || res.New != 4 {
			t.Fatalf("poll: %+v", res)
		}
		st, _ := af.s.AlertImportOf(t.Context(), af.c)
		if st.State != "behind" || st.LagSeconds < AlertPollEvery.Seconds() {
			t.Errorf("behind: %+v", st)
		}
		for range 10 {
			af.poll()
		}
		st, _ = af.s.AlertImportOf(t.Context(), af.c)
		if st.State != "ok" || st.Imported != 30 || st.LagSeconds > AlertPollEvery.Seconds() {
			t.Errorf("caught up: %+v", st)
		}
	})
}

// The loop guard: an alert about an event NeoDesk sent is marked, as
// this installation's own when the event names this installation.
func TestAlertAboutNeoDeskEventsIsMarked(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		own, err := af.s.installationID(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		af.switchOn(0)
		af.poll()
		t0 := af.now
		mine := alertDoc(t0.Add(time.Second), "master", "10.1", "000", 10, "117900", "neodesk", "neodesk_signin")
		mine.Integration, mine.Instance = raw("neodesk"), raw(own)
		other := alertDoc(t0.Add(2*time.Second), "master", "10.2", "000", 10, "117901", "neodesk")
		other.Integration, other.Instance = raw("neodesk"), raw("another-installation")
		groupOnly := alertDoc(t0.Add(3*time.Second), "master", "10.3", "000", 10, "120001", "neodesk", "site")
		plain := alertDoc(t0.Add(4*time.Second), "master", "10.4", "001", 10, "5760")
		af.idx.add(mine, other, groupOnly, plain)
		res := af.poll()
		if res.New != 4 || res.NeoDesk != 3 {
			t.Fatalf("poll: %+v", res)
		}
		for _, r := range af.rows() {
			wantAbout, wantOwn := r.AlertID != "10.4", r.AlertID == "10.1"
			if r.AboutNeoDesk != wantAbout || r.OwnEvent != wantOwn {
				t.Errorf("%s: about %v own %v", r.AlertID, r.AboutNeoDesk, r.OwnEvent)
			}
		}
	})
}

// An alert carries the device its agent is linked to when it is read,
// and the device's organization; an unlinked agent's alert has none.
// A connection of an organization hides a row whose device left it.
func TestAlertCarriesTheLinkedDeviceAndFollowsIt(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeOrganization, "acme")
		af.device("100000001", "pc-01", "203.0.113.5", "acme")
		af.fakes[af.c.ID].set(active("001", "pc-01", "203.0.113.5"), active("002", "pc-02", "203.0.113.6"))
		if _, err := af.s.SyncAgentsNow(t.Context(), af.c.ID); err != nil {
			t.Fatal(err)
		}
		if err := af.s.AgentRegistered(t.Context(), af.c.ID, "001", "100000001"); err != nil {
			t.Fatal(err)
		}
		af.next()
		if _, err := af.s.SyncAgentsNow(t.Context(), af.c.ID); err != nil {
			t.Fatal(err)
		}
		if a := af.agent(af.c, "001"); a.DeviceID != "100000001" {
			t.Fatalf("not linked: %+v", a)
		}
		af.switchOn(0)
		af.poll()
		t0 := af.now
		af.idx.add(alertDoc(t0.Add(time.Second), "master", "11.1", "001", 10, "5760"), alertDoc(t0.Add(time.Second), "master", "11.2", "002", 10, "5760"))
		af.poll()
		list, err := af.s.Alerts(t.Context(), AlertFilter{ConnectionID: af.c.ID, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if list.Total != 2 {
			t.Fatalf("list: %+v", list)
		}
		for _, a := range list.Alerts {
			want := map[string]string{"001": "100000001", "002": ""}[a.AgentID]
			if a.DeviceID != want || a.OrgID != "acme" {
				t.Errorf("%s: device %q org %q", a.AgentID, a.DeviceID, a.OrgID)
			}
		}
		if l, _ := af.s.Alerts(t.Context(), AlertFilter{DeviceID: "100000001", Limit: 50}); l.Total != 1 {
			t.Errorf("device filter: %d", l.Total)
		}
		// The device moves to another organization: its row is hidden
		af.exec(`UPDATE org_devices SET org_id = 'globex' WHERE device_id = '100000001'`)
		if l, _ := af.s.Alerts(t.Context(), AlertFilter{ConnectionID: af.c.ID, Limit: 50}); l.Total != 1 || l.Alerts[0].AgentID != "002" {
			t.Errorf("after the move: %+v", l)
		}
	})
}

// Rows go after the days the connection keeps them, the oldest beyond
// the row cap, keys after AlertKeyKeep.
func TestAlertRetention(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		if _, _, err := af.s.UpdateAlertImport(t.Context(), af.c.ID, AlertImportInput{KeepDays: ptr(1)}); err != nil {
			t.Fatal(err)
		}
		af.switchOn(24)
		t0 := af.now
		for i := range 6 {
			af.idx.add(alertDoc(t0.Add(-time.Duration(20-i)*time.Hour), "master", fmt.Sprintf("12.%d", i), strconv.Itoa(100+i), 10, "5760"))
		}
		af.poll()
		if n := len(af.rows()); n != 6 {
			t.Fatalf("%d rows", n)
		}
		old := maxAlertRows
		maxAlertRows = 4
		t.Cleanup(func() { maxAlertRows = old })
		af.now = t0.Add(5 * time.Hour) // 12.0 is 25 hours old now, 12.1 24
		if err := af.s.PruneAlerts(t.Context()); err != nil {
			t.Fatal(err)
		}
		rows := af.rows()
		if len(rows) != 4 || rows[0].AlertID != "12.2" {
			t.Fatalf("after: %d rows from %s", len(rows), rows[0].AlertID)
		}
		var keys int
		_ = db.QueryRow(t.Context(), `SELECT COUNT(*) FROM wazuh_alert_keys`).Scan(&keys)
		if keys != 6 {
			t.Errorf("%d keys, want 6 (none 26 hours old yet)", keys)
		}
		af.now = t0.Add(7 * time.Hour)
		if err := af.s.PruneAlerts(t.Context()); err != nil {
			t.Fatal(err)
		}
		_ = db.QueryRow(t.Context(), `SELECT COUNT(*) FROM wazuh_alert_keys`).Scan(&keys)
		if keys != 5 {
			t.Errorf("%d keys, want 5 (the 27 hours old one gone)", keys)
		}
		if p := af.cursor().Pruned; p < 2 {
			t.Errorf("pruned %d", p)
		}
	})
}
