package console

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/auditlog"
	"github.com/neodeskapp/neodesk/neodesk-server/console/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/maintenance"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// wazuhConsole is a console on a migrated database.
func wazuhConsole(t *testing.T) (*Server, *store.DB) {
	t.Helper()
	cfg := &config.Config{
		Host: "127.0.0.1", DataDir: t.TempDir(), UploadsDir: t.TempDir(),
		LangDir: "static/files/lang", WebUIDir: t.TempDir(), DefaultLanguage: "en",
		Getenv: func(key string) string {
			if key == "SESSION_SECRET" {
				return testSecret
			}
			return ""
		},
	}
	db := storetest.Migrated(t)
	s, err := New(context.Background(), Options{Config: cfg, Store: db, API: http.NotFoundHandler()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, db
}

// sourcesOf are the sources of the queued events of a type, by subject.
func sourcesOf(t *testing.T, db *store.DB, typ string) map[string]string {
	t.Helper()
	rows, err := db.Query(context.Background(), `SELECT body FROM integration_events WHERE type = ?`, typ)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Subject string `json:"subject"`
			Source  string `json:"source"`
		}
		_ = json.Unmarshal([]byte(body), &ev)
		out[ev.Subject] = ev.Source
	}
	return out
}

func addAlertRule(t *testing.T, db *store.DB, name, kind string) int64 {
	t.Helper()
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO alert_rules (name, condition_type) VALUES (?, ?)`, name, kind); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.QueryRow(ctx, `SELECT MAX(id) FROM alert_rules WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// The quiet-hour summary of a Wazuh alert rule is made of alerts raised
// from Wazuh: it carries the source wazuh, so the Wazuh event target
// skips it. Another rule's summary is NeoDesk's own.
func TestQuietSummaryOfAWazuhRuleKeepsTheSource(t *testing.T) {
	s, db := wazuhConsole(t)
	ctx := context.Background()
	wz := addAlertRule(t, db, "from wazuh", alerts.RuleTypeWazuh)
	own := addAlertRule(t, db, "own", "custom")
	item := []maintenance.SummaryItem{{AlertID: 1, DeviceID: "D1", Severity: "critical", Message: "m"}}
	s.sendQuietSummary(ctx, &maintenance.Summary{RuleID: wz, RuleName: "from wazuh", Items: item})
	s.sendQuietSummary(ctx, &maintenance.Summary{RuleID: own, RuleName: "own", Items: item})
	got := sourcesOf(t, db, "alert.summary")
	if len(got) != 2 || got["from wazuh"] != "wazuh" || got["own"] != "" {
		t.Fatalf("summaries' sources %v", got)
	}
}

// The ticket door opens one ticket per alert, also when the work that
// asks for it runs again after a crash; the ticket's event and its audit
// entry carry the source of the context (wazuh).
func TestAlertTicketIsOpenedOncePerAlert(t *testing.T) {
	s, db := wazuhConsole(t)
	ctx := auditlog.WithSource(context.Background(), alerts.SourceWazuh)
	tk := alerts.WazuhTicket{AlertID: 7, RuleID: "1", RuleName: "Rule", DeviceID: "D1", Title: "Wazuh: sshd", Description: "d", Priority: "high"}
	first, err := s.openAlertTicket(ctx, tk)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.openAlertTicket(ctx, tk)
	if err != nil || again != first {
		t.Fatalf("again: %d (first %d), %v", again, first, err)
	}
	other, err := s.openAlertTicket(ctx, alerts.WazuhTicket{AlertID: 8, DeviceID: "D1", Title: "t"})
	if err != nil || other == first {
		t.Fatalf("another alert: %d, %v", other, err)
	}
	var n int
	_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM tickets WHERE created_by = 'alert #7'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d tickets of alert 7", n)
	}
	if got := sourcesOf(t, db, "ticket.created"); len(got) != 2 {
		t.Fatalf("ticket events %v", got)
	} else {
		for subject, source := range got {
			if source != "wazuh" {
				t.Errorf("ticket event %q: source %q", subject, source)
			}
		}
	}
	rows, err := db.Query(ctx, `SELECT COALESCE(r.source, '-') FROM audit_log l LEFT JOIN audit_refs r ON r.seq = l.chain_seq WHERE l.action = 'ticket_created'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	entries := 0
	for rows.Next() {
		var source string
		_ = rows.Scan(&source)
		entries++
		if source != "wazuh" {
			t.Errorf("audit entry's source %q", source)
		}
	}
	if entries != 2 {
		t.Errorf("%d audit entries", entries)
	}
}

// The brake pauses a rule until a person resumes it: a pause of the whole
// rule for the longest time there is, by the server.
func TestBrakePausesTheRule(t *testing.T) {
	s, db := wazuhConsole(t)
	ctx := context.Background()
	id := addAlertRule(t, db, "from wazuh", alerts.RuleTypeWazuh)
	if err := s.pauseAlertRule(ctx, id); err != nil {
		t.Fatal(err)
	}
	var device, by string
	var until int64
	if err := db.QueryRow(ctx, `SELECT device_id, created_by, until_ms FROM maintenance_snoozes WHERE rule_id = ?`, id).Scan(&device, &by, &until); err != nil {
		t.Fatal(err)
	}
	if device != "" || by != "system" || time.UnixMilli(until).Before(time.Now().AddDate(0, 0, 365)) {
		t.Fatalf("pause: device %q, by %q, until %s", device, by, time.UnixMilli(until))
	}
}

// A step of the follow-up work that keeps failing (here the ticket door,
// its table gone) is retried later and never holds up the default rule.
func TestDefaultRuleIsMadeWhileTheWorkFails(t *testing.T) {
	s, db := wazuhConsole(t)
	ctx := context.Background()
	rule := addAlertRule(t, db, "from wazuh", alerts.RuleTypeWazuh)
	if _, err := db.Exec(ctx, `INSERT INTO alert_history (rule_id, device_id, message, triggered_at, source, external_id, work)
		VALUES (?, 'D1', 'm', '2026-01-01T00:00:00.000Z', 'wazuh', 'wazuh|c|001|m|1', '{"ticket":{"alert_id":1,"device_id":"D1","title":"t"}}')`, rule); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DROP TABLE tickets`); err != nil {
		t.Fatal(err)
	}
	if err := (wazuhRaiser{s: s}).ImportSwitchedOn(ctx); err != nil {
		t.Fatalf("switched on: %v", err)
	}
	var n int
	_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM alert_rules WHERE name = ?`, alerts.DefaultWazuhRuleName).Scan(&n)
	var work string
	_ = db.QueryRow(ctx, `SELECT COALESCE(work, '') FROM alert_history`).Scan(&work)
	if n != 1 || work == "" {
		t.Fatalf("%d default rules, work %q", n, work)
	}
}
