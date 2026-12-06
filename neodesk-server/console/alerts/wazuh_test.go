package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/auditlog"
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
	// failTickets fails that many ticket calls
	failTickets int
	paused      []int64
	audits      []string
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
				if w.failTickets > 0 {
					w.failTickets--
					return 0, errors.New("tickets down")
				}
				w.tickets = append(w.tickets, tk)
				return int64(len(w.tickets)), nil
			},
			// A paused rule: the gate drops what it raises from then on
			Pause: func(_ context.Context, id int64) error {
				w.paused = append(w.paused, id)
				w.gate.set(Decision{Drop: true})
				return nil
			},
			Audit: func(ctx context.Context, action, details string) {
				w.audits = append(w.audits, action+" "+auditlog.SourceOf(ctx)+": "+details)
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

func (w *wazuhWorld) raise(alerts ...WazuhAlert) int {
	w.t.Helper()
	n, err := w.engine.RaiseWazuh(context.Background(), alerts)
	if err != nil {
		w.t.Fatal(err)
	}
	w.engine.Wait()
	return n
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
func (w *wazuhWorld) events() []integrations.Event { return w.eventsOf("alert.raised") }

func (w *wazuhWorld) eventsOf(typ string) []integrations.Event {
	w.t.Helper()
	rows, err := w.db.Query(context.Background(), `SELECT body FROM integration_events WHERE type = ? ORDER BY created_ms, id`, typ)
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
		if n := w.raise(a); n != 1 {
			t.Fatalf("raised %d", n)
		}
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
		if n := w.raise(a); n != 0 {
			t.Fatalf("raised %d again", n)
		}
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

// An alert about another NeoDesk installation's events raises nothing
// through a rule that doesn't ask for them, also the default rule; a rule
// that asks raises an alert whose event carries the source wazuh. (This
// installation's own events never get here: the reader keeps them back.)
func TestWazuhAlertAboutNeoDeskRaisesOnlyWhenAsked(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		if _, err := EnsureDefaultWazuhRule(context.Background(), w.db); err != nil {
			t.Fatal(err)
		}
		own := wazuhAlert("2.1", "", 12, "neodesk", "neodesk_signin")
		own.AboutNeoDesk, own.RuleID, own.AgentID = true, "117900", "000"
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
		if p := parts[strconv.FormatInt(id, 10)]; p == nil || p.MinLevel != 12 || !p.Unlinked || p.NeoDeskEvents || p.OpenTicket || p.BrakePerHour != 60 {
			t.Fatalf("its part: %+v", p)
		}
		var name, sev, typ, emails string
		var cooldown int
		_ = w.db.QueryRow(context.Background(), `SELECT name, severity, condition_type, cooldown_secs, COALESCE(notify_emails, '') FROM alert_rules WHERE id = ?`, id).
			Scan(&name, &sev, &typ, &cooldown, &emails)
		if name != DefaultWazuhRuleName || sev != "critical" || typ != RuleTypeWazuh || cooldown != 900 || emails != "" {
			t.Fatalf("rule: %s %s %s %d %q", name, sev, typ, cooldown, emails)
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

// open_ticket opens a ticket only for an alert with a device: an alert
// of an agent linked to none is raised and sent, and opens nothing.
func TestWazuhTicketOnlyOnADevice(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		w.rule(WazuhRule{MinLevel: 7, Unlinked: true, OpenTicket: true}, nil)
		w.raise(wazuhAlert("6.1", "", 10))
		if len(w.history()) != 1 || len(w.events()) != 1 || len(w.tickets) != 0 {
			t.Fatalf("history %v, %d events, tickets %+v", w.history(), len(w.events()), w.tickets)
		}
		w.raise(wazuhAlert("6.2", "D1", 10))
		if len(w.tickets) != 1 || w.tickets[0].DeviceID != "D1" {
			t.Fatalf("tickets %+v", w.tickets)
		}
	})
}

// What a raised alert has to send is stored with its row: a ticket that
// fails stays to do, the event isn't queued twice, and a run that stopped
// after sending and before clearing (a crash) hands the same alert in
// again, which the event's key and the ticket's alert id make one.
func TestWazuhWorkIsDurable(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		ctx := context.Background()
		w.rule(WazuhRule{MinLevel: 7, OpenTicket: true}, nil)
		w.failTickets = 1
		n, err := w.engine.RaiseWazuh(ctx, []WazuhAlert{wazuhAlert("7.1", "D1", 10)})
		if n != 1 || err == nil {
			t.Fatalf("raised %d, %v", n, err)
		}
		var work sql.NullString
		_ = w.db.QueryRow(ctx, `SELECT work FROM alert_history`).Scan(&work)
		if len(w.events()) != 1 || len(w.tickets) != 0 || !strings.Contains(work.String, `"ticket"`) || strings.Contains(work.String, `"event"`) {
			t.Fatalf("after the failed ticket: %d events, %d tickets, work %q", len(w.events()), len(w.tickets), work.String)
		}
		if err := w.engine.RunWazuhWorkOnce(ctx); err != nil {
			t.Fatal(err)
		}
		_ = w.db.QueryRow(ctx, `SELECT work FROM alert_history`).Scan(&work)
		if len(w.events()) != 1 || len(w.tickets) != 1 || work.Valid {
			t.Fatalf("after the retry: %d events, %d tickets, work %q", len(w.events()), len(w.tickets), work.String)
		}
		// A crash between the sending and the clearing: the whole work again
		var id int64
		_ = w.db.QueryRow(ctx, `SELECT id FROM alert_history`).Scan(&id)
		again := wazuhWork{Event: w.engine.wazuhEvent(id, Rule{}, "Rule", "critical", "m", "t", wazuhAlert("7.1", "D1", 10)),
			Key: "alert.raised:" + strconv.FormatInt(id, 10), Ticket: &WazuhTicket{AlertID: id, DeviceID: "D1"}}
		raw, _ := json.Marshal(again)
		w.exec(`UPDATE alert_history SET work = ?`, string(raw))
		if err := w.engine.RunWazuhWorkOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(w.events()) != 1 || len(w.tickets) != 2 || w.tickets[0].AlertID != id || w.tickets[1].AlertID != id {
			t.Fatalf("after the crash: %d events, tickets %+v", len(w.events()), w.tickets)
		}
	})
}

// A failed read of the rules is an error, so the reader keeps its rows
// waiting instead of taking them as raised by none.
func TestWazuhRulesThatCantBeReadAreAnError(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		w.rule(WazuhRule{MinLevel: 7}, nil)
		w.exec(`DROP TABLE alert_rule_wazuh`)
		if n, err := w.engine.RaiseWazuh(context.Background(), []WazuhAlert{wazuhAlert("8.1", "D1", 10)}); err == nil || n != 0 {
			t.Fatalf("raised %d, %v", n, err)
		}
	})
}

// The brake: a feed that hands every raised alert back as a new one (a
// loop through some other system) raises brake_per_hour alerts and one
// more, then the rule pauses itself, writes alert_rule_paused and raises
// one alert about that, which is NeoDesk's own (no source).
func TestWazuhRuleBrakes(t *testing.T) {
	eachWazuhWorld(t, func(t *testing.T, w *wazuhWorld) {
		id := w.rule(WazuhRule{MinLevel: 7, BrakePerHour: 3}, nil)
		raised := 0
		// each alert on a device of its own, past the cooldown per device
		next := wazuhAlert("9.0", "D0", 10)
		for i := 1; i <= 20; i++ {
			n := w.raise(next)
			if n == 0 {
				break
			}
			raised += n
			next = wazuhAlert("9."+strconv.Itoa(i), "D"+strconv.Itoa(i), 10)
		}
		if raised != 4 || len(w.paused) != 1 || w.paused[0] != id {
			t.Fatalf("raised %d, paused %v", raised, w.paused)
		}
		if len(w.audits) != 1 || !strings.HasPrefix(w.audits[0], "alert_rule_paused : ") || !strings.Contains(w.audits[0], "brake of 3") {
			t.Fatalf("audits %q", w.audits)
		}
		fromWazuh, brakes := 0, 0
		for _, ev := range w.events() {
			switch {
			case ev.Source == integrations.SourceWazuh && ev.Data["metric"] == RuleTypeWazuh:
				fromWazuh++
			case ev.Source == "" && ev.Data["metric"] == "wazuh_alert_brake":
				brakes++
			default:
				t.Errorf("event %s %v", ev.Source, ev.Data["metric"])
			}
		}
		if fromWazuh != 4 || brakes != 1 {
			t.Fatalf("%d events from Wazuh, %d of the brake", fromWazuh, brakes)
		}
		if got := w.history(); len(got) != 5 || !strings.Contains(got[4], " - - - ") {
			t.Fatalf("history %v", got)
		}
	})
}

var _ = time.Second
