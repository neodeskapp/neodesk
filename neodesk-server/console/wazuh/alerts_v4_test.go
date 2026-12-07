package wazuh

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The alert search as a real Wazuh 4.14.11 indexer answered it
// (testdata/v4/alerts_page.json, the brute force alert 5763 of an agent
// fed failed sshd logins): the request asks in the poller's order with
// search_after, no total, the level and the time; the answer becomes an
// alert with its position and members.
func TestV4AlertsReadsARecordedPage(t *testing.T) {
	f := newFake(t)
	f.routes["POST /wazuh-alerts-*/_search"] = "alerts_page"
	s := testService(t, nil)
	cl := clientOf(t, s, connect(t, s, f))
	after := AlertPos{TimeMS: 1796590850000, Manager: "wazuh.manager", ID: "1796590850.1"}
	from := time.UnixMilli(after.TimeMS)
	p, err := cl.Alerts(t.Context(), AlertQuery{After: &after, From: from, To: from.Add(time.Hour), MinLevel: 7, Size: 2, Manager: "wazuh.manager"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Alerts) != 1 {
		t.Fatalf("alerts: %+v", p.Alerts)
	}
	a := p.Alerts[0]
	if a.Pos != (AlertPos{TimeMS: 1796590855816, Manager: "wazuh.manager", ID: "1796590855.1412867"}) ||
		a.Index != "wazuh-alerts-4.x-2026.12.06" || a.DocID != "ZfkoTaIBrSwuux53_2cz" {
		t.Errorf("position: %+v", a)
	}
	c, ok := cleanAlert(a, "")
	if !ok || c.Level != 10 || c.RuleID != "5763" || c.AgentID != "001" || c.AgentName != "nd-live-agent" ||
		strings.Join(c.Groups, ",") != "syslog,sshd,authentication_failures" || !strings.Contains(c.Data, `"srcip":"198.51.100.7"`) ||
		c.AboutNeoDesk || c.Hidden != 0 {
		t.Errorf("alert: %+v", c)
	}
	var body struct {
		Size           int    `json:"size"`
		TrackTotalHits bool   `json:"track_total_hits"`
		SearchAfter    []any  `json:"search_after"`
		Sort           []any  `json:"sort"`
		Query          any    `json:"query"`
		Source         any    `json:"_source"`
		Timeout        string `json:"timeout"`
	}
	if err := json.Unmarshal([]byte(f.bodies["POST /wazuh-alerts-*/_search"][0]), &body); err != nil {
		t.Fatal(err)
	}
	q, _ := json.Marshal(body.Query)
	sorted, _ := json.Marshal(body.Sort)
	if body.Size != 2 || body.TrackTotalHits || len(body.SearchAfter) != 3 || body.SearchAfter[0] != float64(after.TimeMS) ||
		body.SearchAfter[2] != after.ID || string(sorted) != `[{"timestamp":{"order":"asc"}},{"manager.name":{"order":"asc"}},{"id":{"order":"asc"}}]` ||
		!strings.Contains(string(q), `"rule.level":{"gte":7}`) || !strings.Contains(string(q), `"gte":"2026-12-06T21:00:50.000Z"`) || !strings.Contains(string(q), `"exists":{"field":"manager.name"}`) ||
		!strings.Contains(string(q), `{"term":{"manager.name":"wazuh.manager"}}`) {
		t.Errorf("request: %+v %s %s", body, q, sorted)
	}
	// A cluster is asked for by its name; a search without a manager never goes out
	if _, err := cl.Alerts(t.Context(), AlertQuery{From: from, To: from.Add(time.Hour), Size: 2, Manager: "wazuh.manager", Cluster: "wazuh-test"}); err != nil {
		t.Fatal(err)
	}
	if b := f.bodies["POST /wazuh-alerts-*/_search"]; !strings.Contains(b[len(b)-1], `{"term":{"cluster.name":"wazuh-test"}}`) ||
		strings.Contains(b[len(b)-1], `{"term":{"manager.name"`) {
		t.Errorf("cluster request: %s", b[len(b)-1])
	}
	if _, err := cl.Alerts(t.Context(), AlertQuery{From: from, To: from.Add(time.Hour), Size: 2}); err == nil {
		t.Error("a search for every manager's alerts went out")
	}
}

// What the client refuses in an answer: a search that timed out or
// missed a shard (its alerts would never be read). A hit whose sort
// values aren't a time, a manager and an id comes back marked, without a
// position, for the reader to skip and count; more hits than asked are
// cut to the size.
func TestV4AlertsRefusesWhatItCantFollow(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		bad          int // -1: an error
		hits         int
	}{
		{"timed out", `{"timed_out":true,"_shards":{"failed":0},"hits":{"hits":[]}}`, -1, 0},
		{"shard failed", `{"timed_out":false,"_shards":{"failed":1},"hits":{"hits":[]}}`, -1, 0},
		{"no hits", `{"timed_out":false,"_shards":{"failed":0}}`, -1, 0},
		{"sort is text", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_id":"a","sort":["1796590855816","m","1.1"]}]}}`, 1, 1},
		{"sort too short", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_id":"a","sort":[1796590855816,"m"]}]}}`, 1, 1},
		{"manager with a control byte", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_id":"a","sort":[1796590855816,"m\u0000","1.1"]}]}}`, 1, 1},
		{"id too long", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_id":"a","sort":[1796590855816,"m","` + strings.Repeat("1", 300) + `"]}]}}`, 1, 1},
		{"negative time", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"_id":"a","sort":[-5,"m","1.1"]}]}}`, 1, 1},
		{"more than asked", `{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[{"sort":[1,"m","1.1"]},{"sort":[2,"m","1.2"]}]}}`, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			f.handle = func(w http.ResponseWriter, r *http.Request, body []byte) bool {
				if r.URL.Path != "/wazuh-alerts-*/_search" {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.answer))
				return true
			}
			s := testService(t, nil)
			cl := clientOf(t, s, connect(t, s, f))
			p, err := cl.Alerts(t.Context(), AlertQuery{From: time.Unix(0, 0), To: time.Now(), MinLevel: 7, Size: 1, Manager: "wazuh.manager"})
			if tc.bad < 0 {
				var req *RequestError
				if !errors.As(err, &req) || req.Target != TargetIndexer {
					t.Fatalf("err: %v", err)
				}
				return
			}
			if err != nil || len(p.Alerts) != tc.hits {
				t.Fatalf("page %+v, err %v", p, err)
			}
			bad := 0
			for _, a := range p.Alerts {
				if a.BadSort {
					bad++
				}
			}
			if bad != tc.bad {
				t.Fatalf("%d hits marked, want %d", bad, tc.bad)
			}
		})
	}
}
