package alerts

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// wazuhWorld is an engine with the integrations' queue, a gate the test
// sets, a scope resolver and a ticket door that records.
type wazuhWorld struct {
	t       *testing.T
	db      *store.DB
	engine  *Engine
	gate    *dateGate
	mailer  *fakeMailer
	tickets []WazuhTicket
	mu      sync.Mutex
	scopes  map[string][]string
}

func eachWazuhWorld(t *testing.T, fn func(t *testing.T, w *wazuhWorld)) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		db = storetest.Prepare(t, db, storetest.GoServerFirst)
		if err := integrations.Ensure(context.Background(), db); err != nil {
			t.Fatal(err)
		}
		w := &wazuhWorld{t: t, db: db, gate: &dateGate{}, mailer: &fakeMailer{}, scopes: map[string][]string{}}
		w.engine = New(Options{
			DB: db, Mail: w.mailer, Logger: &logLines{}, Gate: w.gate,
			Integrations: integrations.New(integrations.Options{DB: db}),
			Resolve: func(_ context.Context, scope string) ([]string, error) {
				return w.scopes[scope], nil
			},
			Ticket: func(_ context.Context, tk WazuhTicket) (int64, error) {
				w.mu.Lock()
				defer w.mu.Unlock()
				w.tickets = append(w.tickets, tk)
				return int64(len(w.tickets)), nil
			},
		})
		fn(t, w)
	})
}

func (w *wazuhWorld) rule(wr WazuhRule, more map[string]any) int64 {
	w.t.Helper()
	if more == nil {
		more = map[string]any{}
	}
	if _, ok := more["severity"]; !ok {
		more["severity"] = "critical"
	}
	id := addRule(w.t, w.db, RuleTypeWazuh, "gte", float64(wr.MinLevel), more)
	if err := SetWazuhRule(context.Background(), w.db, id, wr); err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *wazuhWorld) raise(alerts ...WazuhAlert) {
	w.t.Helper()
	if err := w.engine.RaiseWazuh(context.Background(), alerts); err != nil {
		w.t.Fatal(err)
	}
	w.engine.Wait()
}

// history is alert_history as "rule device source external org", oldest
// first.
func (w *wazuhWorld) history() []string {
	w.t.Helper()
	rows, err := w.db.Query(context.Background(), `SELECT rule_id, COALESCE(device_id, '-'), COALESCE(source, '-'), COALESCE(external_id, '-'),
		COALESCE(org_id, '-') FROM alert_history ORDER BY id`)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var rule int64
		var device, source, ext, org string
		if err := rows.Scan(&rule, &device, &source, &ext, &org); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, strings.Join([]string{strconv.FormatInt(rule, 10), device, source, ext, org}, " "))
	}
	return out
}

// events are the queued alert.raised events.
func (w *wazuhWorld) events() []integrations.Event {
	w.t.Helper()
	rows, err := w.db.Query(context.Background(), `SELECT body FROM integration_events WHERE type = 'alert.raised' ORDER BY created_ms, id`)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []integrations.Event
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			w.t.Fatal(err)
		}
		var ev integrations.Event
		if err := json.Unmarshal([]byte(body), &ev); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func wazuhAlert(id, device string, level int, groups ...string) WazuhAlert {
	if len(groups) == 0 {
		groups = []string{"syslog", "sshd", "authentication_failures"}
	}
	return WazuhAlert{ConnectionID: "wzc_1", ConnectionName: "Wazuh", Manager: "wazuh.manager", AlertID: id, TimeMS: 1_800_000_000_000,
		AgentID: "001", AgentName: "pc-01", DeviceID: device, OrgID: "acme", Level: level, RuleID: "5763",
		Description: "sshd: brute force trying to get access to the system.", Groups: groups, MITRE: []string{"T1110.001"}}
}

// A matching alert is raised once per rule: written with source wazuh,
// its external id and the organization, sent as alert.raised with the
// source wazuh (which the Wazuh target never sends back), mailed, and a
// ticket on the device when the rule asks. Handed over again (a poll
// that ran twice), it raises nothing.
func TestWazuhAlertIsRaisedOnceWithItsSource(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 10, Groups: []string{"authentication_failures"}, OpenTicket: true},
			map[string]any{"notify_emails": "soc@example.com"})
		a := wazuhAlert("1.1", "100000001", 10)
		w.raise(a)
		want := []string{strconv.FormatInt(id, 10) + " 100000001 wazuh wazuh|wzc_1|001|wazuh.manager|1.1 acme"}
		if got := w.history(); strings.Join(got, ";") != strings.Join(want, ";") {
			t.Fatalf("history %v, want %v", got, want)
		}
		evs := w.events()
		if len(evs) != 1 || evs[0].Source != integrations.SourceWazuh || evs[0].Device == nil || evs[0].Device.ID != "100000001" ||
			evs[0].Data["source"] != "wazuh" || evs[0].OrganizationID != "acme" {
			t.Fatalf("events: %+v", evs)
		}
		wz, _ := evs[0].Data["wazuh"].(map[string]any)
		if wz["rule_id"] != "5763" || wz["alert_id"] != "1.1" || wz["agent_name"] != "pc-01" {
			t.Errorf("event's wazuh block: %v", wz)
		}
		if n := len(w.mailer.keys()); n != 1 {
			t.Errorf("%d mails", n)
		}
		if len(w.tickets) != 1 || w.tickets[0].DeviceID != "100000001" || w.tickets[0].Priority != "high" ||
			!strings.Contains(w.tickets[0].Description, "rule 5763") {
			t.Errorf("tickets: %+v", w.tickets)
		}
		// The same alert again: refused by its external id, even after the
		// cooldown
		w.exec(`UPDATE alert_history SET triggered_at = ?`, "2000-01-01T00:00:00.000Z")
		w.raise(a)
		if got := w.history(); len(got) != 1 || len(w.events()) != 1 || len(w.tickets) != 1 {
			t.Fatalf("raised again: %v", got)
		}
	})
}

func (w *wazuhWorld) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Exec(context.Background(), q, args...); err != nil {
		w.t.Fatal(err)
	}
}

// The rule's parts: level, groups, rule ids, MITRE (a technique takes
// its sub-techniques), connection, devices as a scope, unlinked agents.
func TestWazuhRuleMatches(t *testing.T) {
	a := wazuhAlert("1", "D", 10)
	for _, tc := range []struct {
		name string
		rule WazuhRule
		a    WazuhAlert
		want bool
	}{
		{"level below", WazuhRule{MinLevel: 11}, a, false},
		{"level", WazuhRule{MinLevel: 10}, a, true},
		{"group", WazuhRule{Groups: []string{"web", "sshd"}}, a, true},
		{"no group", WazuhRule{Groups: []string{"web"}}, a, false},
		{"rule id", WazuhRule{RuleIDs: []string{"5763"}}, a, true},
		{"other rule id", WazuhRule{RuleIDs: []string{"5760"}}, a, false},
		{"technique takes its sub-technique", WazuhRule{MITRE: []string{"T1110"}}, a, true},
		{"sub-technique", WazuhRule{MITRE: []string{"T1110.001"}}, a, true},
		{"other technique", WazuhRule{MITRE: []string{"T1111"}}, a, false},
		{"connection", WazuhRule{ConnectionID: "wzc_1"}, a, true},
		{"other connection", WazuhRule{ConnectionID: "wzc_2"}, a, false},
		{"unlinked without the switch", WazuhRule{}, wazuhAlert("1", "", 10), false},
		{"unlinked with the switch", WazuhRule{Unlinked: true}, wazuhAlert("1", "", 10), true},
		{"about NeoDesk without the switch", WazuhRule{Unlinked: true}, func() WazuhAlert { x := a; x.AboutNeoDesk = true; return x }(), false},
		{"about NeoDesk with the switch", WazuhRule{NeoDeskEvents: true}, func() WazuhAlert { x := a; x.AboutNeoDesk = true; return x }(), true},
	} {
		if got := tc.rule.Matches(tc.a); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The loop guard: an alert about NeoDesk's own events raises nothing
// through a rule that doesn't ask for them, also the default rule; a rule
// that asks raises an alert whose event carries the source wazuh.
func TestWazuhAlertAboutNeoDeskRaisesOnlyWhenAsked(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		if _, err := EnsureDefaultWazuhRule(context.Background(), w.db); err != nil {
			t.Fatal(err)
		}
		own := wazuhAlert("2.1", "", 12, "neodesk", "neodesk_signin")
		own.AboutNeoDesk, own.OwnEvent, own.RuleID, own.AgentID = true, true, "117900", "000"
		w.raise(own)
		if got := w.history(); len(got) != 0 {
			t.Fatalf("raised without asking: %v", got)
		}
		w.rule(WazuhRule{MinLevel: 7, NeoDeskEvents: true, Unlinked: true}, nil)
		w.raise(own)
		evs := w.events()
		if len(w.history()) != 1 || len(evs) != 1 || evs[0].Source != integrations.SourceWazuh {
			t.Fatalf("asked: %v %+v", w.history(), evs)
		}
	})
}

// The gate decides as for every alert: a pause or a mute drops the
// alert, a maintenance window holds it (written, marked, sent nowhere),
// quiet hours record it for the summary. The cooldown runs per rule and
// device, and per rule and agent for an agent linked to no device, which
// no window holds.
func TestWazuhAlertGoesThroughTheGateAndTheCooldown(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 7, Unlinked: true}, nil)
		w.gate.set(Decision{Drop: true})
		w.raise(wazuhAlert("3.1", "D1", 10))
		if len(w.history()) != 0 {
			t.Fatal("a dropped alert was written")
		}
		w.gate.set(Decision{Hold: &Hold{WindowID: "7", WindowName: "Patch night"}})
		w.raise(wazuhAlert("3.2", "D1", 10))
		if len(w.history()) != 1 || len(w.events()) != 0 || len(w.mailer.keys()) != 0 {
			t.Fatalf("held: %v", w.history())
		}
		var mark string
		_ = w.db.QueryRow(context.Background(), `SELECT kind || ' ' || window_name FROM maintenance_alert_marks`).Scan(&mark)
		if mark != "window Patch night" {
			t.Fatalf("mark %q", mark)
		}
		w.gate.set(Decision{})
		// The held alert doesn't count for the cooldown of the sent ones
		w.raise(wazuhAlert("3.3", "D1", 10))
		if len(w.events()) != 1 {
			t.Fatalf("after the window: %v", w.history())
		}
		// Within the cooldown: the same device stays quiet, another device
		// raises
		w.raise(wazuhAlert("3.4", "D1", 10), wazuhAlert("3.5", "D2", 10))
		if got := w.history(); len(got) != 3 || !strings.Contains(got[2], " D2 ") {
			t.Fatalf("cooldown per device: %v", got)
		}
		// Unlinked: per agent, the device-free alerts of agent 001 and 002
		u1, u2 := wazuhAlert("3.6", "", 10), wazuhAlert("3.7", "", 10)
		u2.AgentID = "002"
		u3 := wazuhAlert("3.8", "", 10)
		w.raise(u1, u2, u3)
		if got := w.history(); len(got) != 5 {
			t.Fatalf("cooldown per agent: %v", got)
		}
		// The gate was asked with no device for those
		last := w.gate.asked[len(w.gate.asked)-1]
		if last.DeviceID != "" || last.RuleID != strconv.FormatInt(id, 10) {
			t.Errorf("gate asked %+v", last)
		}
		// After the cooldown the device raises again
		w.exec(`UPDATE alert_history SET triggered_at = ?`, "2000-01-01T00:00:00.000Z")
		w.raise(wazuhAlert("3.9", "D1", 10))
		if got := w.history(); len(got) != 6 {
			t.Fatalf("after the cooldown: %v", got)
		}
	})
}

// A rule's devices are a scope: only alerts of those devices match,
// never an alert of an unlinked agent.
func TestWazuhRuleDevices(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		w.scopes["group:Servers"] = []string{"S1"}
		w.rule(WazuhRule{MinLevel: 7, Devices: "group:Servers", Unlinked: true}, nil)
		w.raise(wazuhAlert("4.1", "S1", 10), wazuhAlert("4.2", "W1", 10), wazuhAlert("4.3", "", 10))
		if got := w.history(); len(got) != 1 || !strings.Contains(got[0], " S1 ") {
			t.Fatalf("history: %v", got)
		}
	})
}

// The default rule is made once: deleting it doesn't bring it back.
func TestDefaultWazuhRuleIsMadeOnce(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id, err := EnsureDefaultWazuhRule(context.Background(), w.db)
		if err != nil || id == 0 {
			t.Fatalf("first: %d %v", id, err)
		}
		parts, err := WazuhRules(context.Background(), w.db)
		if err != nil {
			t.Fatal(err)
		}
		if p := parts[strconv.FormatInt(id, 10)]; p == nil || p.MinLevel != 12 || !p.Unlinked || p.NeoDeskEvents {
			t.Fatalf("its part: %+v", p)
		}
		var name, sev, typ string
		_ = w.db.QueryRow(context.Background(), `SELECT name, severity, condition_type FROM alert_rules WHERE id = ?`, id).Scan(&name, &sev, &typ)
		if name != DefaultWazuhRuleName || sev != "critical" || typ != RuleTypeWazuh {
			t.Fatalf("rule: %s %s %s", name, sev, typ)
		}
		w.exec(`DELETE FROM alert_rules WHERE id = ?`, id)
		if again, err := EnsureDefaultWazuhRule(context.Background(), w.db); err != nil || again != 0 {
			t.Fatalf("again: %d %v", again, err)
		}
		// It raises level 12 and up
		w.raise(wazuhAlert("5.1", "D", 11))
		if len(w.history()) != 0 {
			t.Fatal("a deleted rule raised")
		}
	})
}

var _ = time.Second
