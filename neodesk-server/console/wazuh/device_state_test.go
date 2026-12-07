package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

const vulnerabilitySearch = "POST /wazuh-states-vulnerabilities-*/_search"

func (fl *fleet) stateConnection(c *Connection, f *fakeAgents, httpFake *fake) *Connection {
	fl.t.Helper()
	out, _, err := fl.s.Update(fl.t.Context(), c.ID, Input{IndexerURL: ptr(httpFake.srv.URL), IndexerUser: ptr("neodesk"),
		IndexerPassword: ptr("indexer-Passw0rd."), CACerts: ptr(httpFake.caPEM())})
	if err != nil {
		fl.t.Fatal(err)
	}
	f.Client = clientOf(fl.t, fl.s, out)
	return out
}

func (fl *fleet) linkedStateFixture(scope, org string) (*Connection, *fakeAgents, *fake) {
	fl.t.Helper()
	w := newFake(fl.t)
	w.routes[vulnerabilitySearch] = "state_vulnerabilities"
	c, f := fl.connection(scope, org, active("001", "pc", ""))
	c = fl.stateConnection(c, f, w)
	fl.device("100000001", "pc", "", org)
	fl.sync(c)
	if _, err := fl.s.Link(fl.t.Context(), c.ID, "001", "100000001", "test"); err != nil {
		fl.t.Fatal(err)
	}
	return c, f, w
}

func (fl *fleet) vulnerabilityState(c *Connection) *VulnerabilityState {
	fl.t.Helper()
	as, err := fl.s.DeviceAgents(fl.t.Context(), "100000001")
	if err != nil || len(as) != 1 {
		fl.t.Fatalf("device summary: %+v %v", as, err)
	}
	return as[0].State.Vulnerabilities
}

func TestStateAggregationPagesAndInventoryScope(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		c, _, w := fl.linkedStateFixture(ScopeOrganization, "acme")
		ctx := t.Context()
		bulk := func(start, end int, org string) {
			t.Helper()
			if err := db.InTx(ctx, func(tx *store.Tx) error {
				for i := start; i <= end; i++ {
					id, device := fmt.Sprintf("%03d", i), fmt.Sprintf("2%08d", i)
					if _, err := tx.Exec(ctx, `INSERT INTO peers (id, hostname) VALUES (?, ?)`, device, id); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, `INSERT INTO org_devices (device_id, org_id) VALUES (?, ?)`, device, org); err != nil {
						return err
					}
					a := &AgentRow{ConnectionID: c.ID, AgentID: id, RegisteredMS: 1_796_000_000_000, OrgID: org, DeviceID: device, Name: id}
					if err := insertAgent(ctx, tx, a); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		bulk(2, 251, "acme")
		bulk(998, 998, "globex")
		w.mu.Lock()
		w.handle = func(rw http.ResponseWriter, r *http.Request, payload []byte) bool {
			if r.Method+" "+r.URL.Path != vulnerabilitySearch {
				return false
			}
			var req struct {
				Query struct {
					Terms struct {
						IDs []string `json:"agent.id"`
					} `json:"terms"`
				} `json:"query"`
			}
			if err := json.Unmarshal(payload, &req); err != nil {
				t.Errorf("query: %v", err)
				rw.WriteHeader(400)
				return true
			}
			ids := req.Query.Terms.IDs
			if len(ids) == 0 || len(ids) > 250 {
				t.Errorf("unbounded query has %d agents", len(ids))
			}
			template := load(t, "state_vulnerabilities")
			var page map[string]any
			_ = json.Unmarshal(template.Body, &page)
			group := page["aggregations"].(map[string]any)["agents"].(map[string]any)
			buckets := map[string]any{}
			for _, id := range ids {
				if id == "998" || id == "000" {
					t.Errorf("queried agent outside the organization's linked inventory: %s", id)
				}
				if id == "001" {
					buckets[id] = group["buckets"].(map[string]any)["001"]
					continue
				}
				buckets[id] = map[string]any{"doc_count": 0, "detected": map[string]any{"value": nil},
					"severity": map[string]any{"buckets": map[string]any{"critical": docCountZero(), "high": docCountZero(), "medium": docCountZero(), "low": docCountZero()}},
					"worst":    map[string]any{"hits": map[string]any{"hits": []any{}}}}
			}
			group["buckets"] = buckets
			_ = json.NewEncoder(rw).Encode(page)
			return true
		}
		w.mu.Unlock()
		got, err := fl.s.syncVulnerabilityState(ctx, c, 2)
		if err != nil || got == nil || got.Requests != 2 || got.Agents != 251 {
			t.Fatalf("sync: %+v %v", got, err)
		}
		if v := fl.vulnerabilityState(c); v == nil || v.Critical != 1 || v.Worst == nil || v.Worst.ID != "CVE-2099-0001" || v.Detected != 1796599920000 {
			t.Fatalf("summary: %+v", v)
		}
	})
}

func docCountZero() map[string]any { return map[string]any{"doc_count": 0} }

func TestStatePartialReadKeepsTheLastCompleteObservation(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		c, _, w := fl.linkedStateFixture(ScopeServer, "")
		ctx := t.Context()
		if _, err := fl.s.syncVulnerabilityState(ctx, c, 1); err != nil {
			t.Fatal(err)
		}
		fl.now = fl.now.Add(stateEvery + time.Second)
		w.mu.Lock()
		w.handle = func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.Method+" "+r.URL.Path != vulnerabilitySearch {
				return false
			}
			body := load(t, "state_vulnerabilities").Body
			bad := strings.NewReplacer(`"failed": 0`, `"failed": 1`, `"Critical"`, `"High"`)
			_, _ = rw.Write([]byte(bad.Replace(string(body))))
			return true
		}
		w.mu.Unlock()
		got, err := fl.s.syncVulnerabilityState(ctx, c, 1)
		if err == nil || got.Complete || got.Agents != 0 || got.PageSize >= stateBatchSize {
			t.Fatalf("partial page: %+v %v", got, err)
		}
		if v := fl.vulnerabilityState(c); v == nil || v.Critical != 1 || v.Worst.Severity != "critical" {
			t.Fatalf("partial result overwrote old state: %+v", v)
		}
		var page int
		if err := db.QueryRow(ctx, `SELECT page_size FROM wazuh_syncs WHERE connection_id = ? AND kind = ?`, c.ID, SyncVulnerabilities).Scan(&page); err != nil || page != got.PageSize {
			t.Fatalf("retry page size %d: %v", page, err)
		}
	})
}

type stateReadHook struct {
	Client
	beforeReturn func()
}

func (c stateReadHook) VulnerabilitySummary(ctx context.Context, agents []stateAgent) (map[string]VulnerabilityState, error) {
	out, err := c.Client.VulnerabilitySummary(ctx, agents)
	c.beforeReturn()
	return out, err
}

func TestStateWritesAreFencedByRegistrationScopeAndFeed(t *testing.T) {
	for _, change := range []string{"reregistered", "moved", "repointed", "disabled", "claim_expired"} {
		t.Run(change, func(t *testing.T) {
			eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
				fl := newFleet(t, db)
				c, f, w := fl.linkedStateFixture(ScopeOrganization, "acme")
				if change == "reregistered" || change == "repointed" || change == "disabled" {
					if got, err := fl.s.syncVulnerabilityState(t.Context(), c, 1); err != nil || got.Agents != 1 {
						t.Fatalf("seed the old observation: %+v %v", got, err)
					}
					fl.now = fl.now.Add(stateEvery + time.Second)
				}
				fl.s.clientFor = func(*Connection) (Client, error) {
					return stateReadHook{f, func() {
						switch change {
						case "reregistered":
							replacement := active("001", "pc", "")
							replacement.DateAdd = "2026-12-07T01:00:00Z"
							f.set(replacement)
							fl.s.clientFor = func(*Connection) (Client, error) { return f, nil }
							fl.sync(c)
						case "moved":
							fl.exec(`UPDATE org_devices SET org_id = 'globex' WHERE device_id = '100000001'`)
						case "repointed":
							if _, _, err := fl.s.Update(t.Context(), c.ID, Input{IndexerURL: ptr(w.srv.URL + "/new"),
								IndexerUser: ptr("neodesk"), IndexerPassword: ptr("new-Passw0rd.")}); err != nil {
								t.Fatal(err)
							}
						case "disabled":
							in := Input{}
							_ = json.Unmarshal([]byte(`{"sync":{"vulnerabilities":false}}`), &in)
							if _, _, err := fl.s.Update(t.Context(), c.ID, in); err != nil {
								t.Fatal(err)
							}
						case "claim_expired":
							fl.exec(`UPDATE wazuh_syncs SET claim_until_ms = 1 WHERE connection_id = ? AND kind = ?`, c.ID, SyncVulnerabilities)
						}
					}}, nil
				}
				result, err := fl.s.syncVulnerabilityState(t.Context(), c, 1)
				if result == nil || result.Agents != 0 || ((change == "repointed" || change == "disabled" || change == "claim_expired") && !errors.Is(err, errSuperseded)) {
					t.Fatalf("%s read: %+v %v", change, result, err)
				}
				var n int
				if err := db.QueryRow(t.Context(), `SELECT COUNT(*) FROM wazuh_device_state WHERE connection_id = ?`, c.ID).Scan(&n); err != nil || n != 0 {
					t.Fatalf("late write left %d rows: %v", n, err)
				}
			})
		})
	}
}

func TestStateSCADailyScheduleAndWorstPolicy(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		fl := newFleet(t, db)
		c, f, _ := fl.linkedStateFixture(ScopeServer, "")
		w := newFake(t)
		w.routes["GET /sca/001"] = "state_sca"
		// Use a real endpoint client for this API read and fake only the
		// inventory sync that linked the agent.
		apiConn := connect(t, fl.s, w)
		f.Client = clientOf(t, fl.s, apiConn)
		ctx := t.Context()
		for _, advance := range []time.Duration{0, time.Minute, 24*time.Hour - time.Minute} {
			fl.now = fl.now.Add(advance)
			if _, err := fl.s.syncSCAState(ctx, c, 1); err != nil {
				t.Fatal(err)
			}
		}
		agents, err := fl.s.DeviceAgents(ctx, "100000001")
		if err != nil || len(agents) != 1 || agents[0].State.SCA == nil || agents[0].State.SCA.Score == nil || *agents[0].State.SCA.Score != 42.5 {
			t.Fatalf("SCA state: %+v %v", agents, err)
		}
		if n := w.count("GET /sca/001"); n != 2 {
			t.Fatalf("%d SCA requests across two days, want 2", n)
		}
		for _, budget := range []int{1, 10, 30} {
			var slots int
			for i := 0; i < 6*1440; i++ {
				n := stateIntervalSlots(fl.now.Add(time.Duration(i)*10*time.Second), budget, 15, 10*time.Second)
				if n > 1 {
					t.Fatalf("budget %d bunched %d SCA reads", budget, n)
				}
				slots += n
			}
			if want := budget * 1440 * 15 / 100; slots != want {
				t.Errorf("budget %d gives %d daily slots, want %d", budget, slots, want)
			}
		}
	})
}

func TestInventoryMACOnlyBoostsExistingSuggestions(t *testing.T) {
	d := device{ID: "one", MACs: []string{"52:54:00:aa:01:02"}}
	a := &AgentRow{Name: "pc", InventoryMACs: d.MACs}
	devices := map[string]device{d.ID: d}
	if got := candidatesFor(a, devices, nil, nil, nil); len(got) != 0 {
		t.Fatalf("MAC alone suggested a link: %+v", got)
	}
	if got := candidatesFor(a, devices, map[string][]device{"pc": {d}}, nil, nil); len(got) != 1 || got[0].score != HostNameScore+AddressScore ||
		strings.Join(got[0].reasons, ",") != "host_name,mac" {
		t.Fatalf("MAC did not boost the hostname suggestion: %+v", got)
	}
}

func TestStateAggregationBoundsBeforeDecoding(t *testing.T) {
	s := testService(t, nil)
	w := newFake(t)
	w.handle = func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.Method+" "+r.URL.Path != vulnerabilitySearch {
			return false
		}
		_, _ = rw.Write([]byte(strings.Repeat("x", (2<<20)+1)))
		return true
	}
	cl := clientOf(t, s, connect(t, s, w))
	agents := make([]stateAgent, stateBatchSize+1)
	for i := range agents {
		agents[i] = stateAgent{ID: fmt.Sprintf("%03d", i+1), RegisteredMS: 1_796_000_000_000}
	}
	if _, err := cl.VulnerabilitySummary(t.Context(), agents); err == nil || w.count(vulnerabilitySearch) != 0 {
		t.Fatal("sent a query larger than one agent batch")
	}
	if _, err := cl.VulnerabilitySummary(t.Context(), agents[:1]); err == nil {
		t.Fatal("oversized answer was accepted")
	} else {
		var req *RequestError
		if !errors.As(err, &req) || req.Kind != KindTooLarge {
			t.Fatalf("oversized answer was decoded: %v", err)
		}
	}
}
