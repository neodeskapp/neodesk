package wazuh_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// hooks is a webhook receiver: the alert.raised events it was sent.
type hooks struct {
	mu     sync.Mutex
	events []integrations.Event
}

func (h *hooks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var p integrations.Payload
	if json.Unmarshal(body, &p) == nil {
		h.mu.Lock()
		h.events = append(h.events, p.Event)
		h.mu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *hooks) raised(rule string) []integrations.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []integrations.Event
	for _, ev := range h.events {
		if ev.Type == integrations.AlertRaised && fmt.Sprint(ev.Data["rule_id"]) == rule {
			out = append(out, ev)
		}
	}
	return out
}

// The alert import against a real manager (.github/test-wazuh/up.sh start
// <version> <dir> --agent), the plan's "done when" of phase 4:
//
//   - Failed sshd logins fed to the real agent make Wazuh raise its brute
//     force rule 5763 (level 10). The poller imports that alert once, on
//     the device the agent is linked to; a "Wazuh alert" rule raises a
//     NeoDesk alert from it, which reaches a webhook the test listens on
//     and opens a ticket on the device. Read again in the overlap, the
//     same alert changes nothing.
//   - The loop guard: a NeoDesk event sent to Wazuh through the API comes
//     back as an alert of NeoDesk's own rules. It is imported marked as
//     about NeoDesk's own events, raises nothing through a rule that
//     doesn't ask for such alerts, and the NeoDesk alert a rule that asks
//     raises is never sent to Wazuh: its delivery to the Wazuh target is
//     skipped.
//
// The poller's requests a minute are logged.
func TestLiveAlerts(t *testing.T) {
	env := liveWazuh(t)
	if env["WAZUH_AGENT_NAME"] == "" {
		t.Fatal("the fixture has no agent: start it with up.sh start <version> <dir> --agent")
	}
	prefix := os.Getenv("WZ_PREFIX")
	if prefix == "" {
		prefix = "wz-conn"
	}
	device := env["WAZUH_AGENT_DEVICE_ID"]
	db := storetest.Prepare(t, storetest.SQLite(t), storetest.GoServerFirst)
	if _, err := db.Exec(context.Background(), `INSERT INTO peers (id, hostname, ip) VALUES ('`+device+`', 'pc-labelled', '')`); err != nil {
		t.Fatal(err)
	}
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		if id, ok := strings.CutPrefix(c.Target, "/api/peers/"); ok && id == device {
			return routetest.Reply{Status: 200, Body: `{"id":"` + id + `","hostname":"pc-labelled"}`}
		}
		return routetest.Reply{Status: 404, Body: `{"error":"not found"}`}
	}
	w := routetest.New(t, routetest.Options{DB: db, API: api})
	deps := w.Server.Deps()
	deps.Integrations.UseGuard(&integrations.Guard{AllowLoopback: true})
	a := w.As("admin")
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); deps.Integrations.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	// The webhook the NeoDesk alerts reach
	rec := &hooks{}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	if got := a.Do("POST", "/api/integrations/targets", `{"kind":"webhook","name":"Alerts","url":"`+srv.URL+`","events":["alert.raised"]}`); got.Status/100 != 2 {
		t.Fatalf("webhook target: %d %s", got.Status, got.Body)
	}

	// The connection, its users made by the setup, the agent linked
	body, _ := json.Marshal(map[string]any{"name": "Alerts", "api_url": env["WAZUH_API_URL"], "indexer_url": env["WAZUH_INDEXER_URL"],
		"ca_certs": env["CA"]})
	var made struct {
		ID string `json:"id"`
	}
	data(t, a.Do("POST", base, string(body)), &made)
	conn := base + "/" + made.ID
	login, _ := json.Marshal(map[string]string{
		"api_user": env["WAZUH_API_ADMIN_USER"], "api_password": env["WAZUH_API_ADMIN_PASSWORD"],
		"indexer_user": env["WAZUH_INDEXER_ADMIN_USER"], "indexer_password": env["WAZUH_INDEXER_ADMIN_PASSWORD"],
	})
	var setup core.SetupResult
	data(t, a.Do("POST", conn+"/setup", string(login)), &setup)
	if !setup.OK {
		t.Fatalf("setup: %s", setup.Error)
	}
	// The test reads the version the event target needs
	if got := a.Do("POST", conn+"/test", "{}"); got.Status != http.StatusOK {
		t.Fatalf("test: %d %s", got.Status, got.Body)
	}
	agentID := ""
	for deadline := time.Now().Add(time.Minute); agentID == "" && time.Now().Before(deadline); {
		var res core.SyncResult
		data(t, a.Do("POST", conn+"/sync", "{}"), &res)
		var sugg struct {
			Suggestions []core.SuggestionView `json:"suggestions"`
		}
		data(t, a.Do("GET", conn+"/suggestions", ""), &sugg)
		for _, s := range sugg.Suggestions {
			if s.DeviceID == device {
				agentID = s.AgentID
			}
		}
		if agentID == "" {
			time.Sleep(3 * time.Second)
		}
	}
	if agentID == "" {
		t.Fatal("the labelled agent was not suggested for its device")
	}
	data(t, a.Do("POST", conn+"/suggestions/confirm", `{"pairs":[{"agent_id":"`+agentID+`","device_id":"`+device+`"}]}`), nil)

	// The rules: the brute force rule with a ticket; one that would take
	// NeoDesk's own events but doesn't ask for them; one that asks
	rule := func(name, wazuh string) string {
		t.Helper()
		var res struct {
			Rule struct {
				ID int `json:"id"`
			} `json:"rule"`
		}
		got := a.Do("POST", "/api/automation/rules", `{"name":"`+name+`","condition_type":"wazuh_alert","severity":"critical","wazuh":`+wazuh+`}`)
		if got.Status != http.StatusCreated || json.Unmarshal([]byte(got.Body), &res) != nil {
			t.Fatalf("rule %s: %d %s", name, got.Status, got.Body)
		}
		return fmt.Sprint(res.Rule.ID)
	}
	bruteForce := rule("SSH brute force", `{"min_level":10,"rule_ids":["5763"],"open_ticket":true}`)
	notAsking := rule("NeoDesk rules, not asked", `{"min_level":7,"groups":["neodesk"],"unlinked":true}`)
	asking := rule("NeoDesk rules, asked", `{"min_level":7,"groups":["neodesk"],"unlinked":true,"neodesk_events":true}`)

	// The import, switched on: the first poll starts from now
	var imp core.AlertImport
	data(t, a.Do("PATCH", conn+"/alert-import", `{"enabled":true}`), &imp)
	if !imp.Enabled || imp.MinLevel != 7 || imp.KeepDays != 30 {
		t.Fatalf("switched on: %+v", imp)
	}
	var polls, requests int
	started := time.Now()
	poll := func() core.AlertPollResult {
		t.Helper()
		var res core.AlertPollResult
		data(t, a.Do("POST", conn+"/alert-import/poll", "{}"), &res)
		polls++
		requests += res.Requests
		if res.Error != "" {
			t.Fatalf("poll: %+v", res)
		}
		return res
	}
	poll()
	defer func() {
		minutes := time.Since(started).Minutes()
		t.Logf("Wazuh %s: %d polls sent %d requests in %.1f minutes, %.1f a minute (a poll every %s would send about %.0f a minute)",
			env["WAZUH_VERSION"], polls, requests, minutes, float64(requests)/minutes, core.AlertPollEvery,
			float64(requests)/float64(max(polls, 1))*(time.Minute.Seconds()/core.AlertPollEvery.Seconds()))
	}()

	// Ten failed sshd logins on the agent, one line at a time: Wazuh's
	// rule 5763 counts eight from one address. Lines written in one burst
	// raised only 5760 on 4.14.11 (analysisd takes them in several threads)
	for i := range 10 {
		line := fmt.Sprintf("%s %s sshd[%d]: Failed password for root from 198.51.100.7 port %d ssh2\n",
			time.Now().UTC().Format(time.Stamp), env["WAZUH_AGENT_NAME"], 4100+i, 40100+i)
		if out, err := liveDocker(t.Context(), []byte(line), "exec", "-i", prefix+"-agent", "sh", "-c",
			"cat >> /var/ossec/logs/active-responses.log"); err != nil {
			t.Fatalf("feed the agent: %v %s", err, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
	alertOf := func(filter string, want func(core.AlertView) bool) core.AlertView {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(3 * time.Second) {
			poll()
			var list core.AlertList
			data(t, a.Do("GET", "/api/integrations/wazuh/alerts?"+filter, ""), &list)
			for _, al := range list.Alerts {
				if want(al) {
					return al
				}
			}
		}
		t.Fatalf("no imported alert for %s", filter)
		return core.AlertView{}
	}
	brute := alertOf("rule_id=5763", func(al core.AlertView) bool { return true })
	if brute.DeviceID != device || brute.AgentID != agentID || brute.Level != 10 || brute.AboutNeoDesk || brute.Manager == "" ||
		brute.AlertID == "" || brute.Count != 1 || !contains(brute.Groups, "sshd") {
		t.Errorf("the imported alert: %+v", brute)
	}
	// The device's own route
	var dev core.AlertList
	data(t, a.Do("GET", "/api/devices/"+device+"/wazuh/alerts?min_level=10", ""), &dev)
	if dev.Total < 1 || dev.Alerts[0].RuleID == "" {
		t.Errorf("the device's alerts: %+v", dev)
	}
	if got := w.As("operator").Do("GET", "/api/devices/"+device+"/wazuh/alerts", ""); got.Status != http.StatusForbidden {
		t.Errorf("without device.security_view: %d", got.Status)
	}

	// The NeoDesk alert: on the webhook, in the history, a ticket
	var hooked []integrations.Event
	for deadline := time.Now().Add(time.Minute); len(hooked) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
		hooked = rec.raised(bruteForce)
	}
	if len(hooked) != 1 || hooked[0].Source != integrations.SourceWazuh || hooked[0].Data["source"] != "wazuh" ||
		hooked[0].Device == nil || hooked[0].Device.ID != device {
		t.Fatalf("webhook: %+v", hooked)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(t.Context(), q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT COUNT(*) FROM alert_history WHERE rule_id = ? AND device_id = ? AND source = 'wazuh'`, bruteForce, device); n != 1 {
		t.Errorf("%d alerts of the brute force rule", n)
	}
	if n := count(`SELECT COUNT(*) FROM tickets WHERE device_id = ? AND title LIKE 'Wazuh: %'`, device); n != 1 {
		t.Errorf("%d tickets on the device", n)
	}
	// Read again in the overlap: nothing changes
	again := poll()
	if again.New != 0 && again.Duplicates == 0 {
		t.Errorf("the overlap: %+v", again)
	}
	time.Sleep(3 * time.Second)
	if n := count(`SELECT COUNT(*) FROM alert_history WHERE rule_id = ?`, bruteForce); n != 1 || len(rec.raised(bruteForce)) != 1 {
		t.Errorf("after the overlap: %d alerts, %d webhooks", n, len(rec.raised(bruteForce)))
	}

	// The loop guard. The pack's rules on the manager, the event target
	// through the API with the security events and alert.raised
	liveInstallPack(t, prefix)
	var events core.EventTarget
	data(t, a.Do("PATCH", conn+"/events", `{"enabled":true,"mode":"api","events":["security.key_mismatch","alert.raised"]}`), &events)
	if events.State != "ready" {
		t.Fatalf("event target: %s (%s)", events.State, events.Reason)
	}
	deps.Integrations.Emit(t.Context(), integrations.Event{Type: integrations.SecurityKeyMismatch,
		Data: map[string]any{"address": "192.0.2.77", "reason": "key_mismatch", "claimed_id": "123456789"}})
	own := alertOf("about_neodesk=yes", func(al core.AlertView) bool { return al.OwnEvent && contains(al.Groups, "neodesk") })
	if own.Level < 7 || own.DeviceID != "" {
		t.Errorf("the alert about NeoDesk's own event: %+v", own)
	}
	var raisedAsking []integrations.Event
	for deadline := time.Now().Add(time.Minute); len(raisedAsking) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
		raisedAsking = rec.raised(asking)
	}
	if len(raisedAsking) != 1 || raisedAsking[0].Source != integrations.SourceWazuh {
		t.Fatalf("the rule that asks: %+v", raisedAsking)
	}
	if n := count(`SELECT COUNT(*) FROM alert_history WHERE rule_id = ?`, notAsking); n != 0 {
		t.Errorf("the rule that doesn't ask raised %d alerts", n)
	}
	// That NeoDesk alert never went to Wazuh: its delivery to the target
	// is skipped, and no alert of NeoDesk's "alert raised" rule follows
	var log struct {
		Deliveries []integrations.Delivery `json:"deliveries"`
	}
	skipped := false
	for deadline := time.Now().Add(30 * time.Second); !skipped && time.Now().Before(deadline); time.Sleep(time.Second) {
		data(t, a.Do("GET", conn+"/events/deliveries?limit=200", ""), &log)
		for _, d := range log.Deliveries {
			if d.EventType == integrations.AlertRaised {
				if d.Status == integrations.StatusSucceeded {
					t.Fatalf("an alert raised from Wazuh was sent to Wazuh: %+v", d)
				}
				skipped = skipped || d.Status == integrations.StatusSkipped
			}
		}
	}
	if !skipped {
		t.Fatalf("no skipped delivery of the alert raised from Wazuh: %+v", log.Deliveries)
	}
	time.Sleep(10 * time.Second)
	poll()
	var list core.AlertList
	data(t, a.Do("GET", "/api/integrations/wazuh/alerts?about_neodesk=yes&limit=200", ""), &list)
	for _, al := range list.Alerts {
		if al.OwnEvent && strings.Contains(al.Description, "Alert raised") {
			t.Errorf("Wazuh alerted on the NeoDesk alert raised from Wazuh: %+v", al)
		}
	}
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// liveInstallPack installs the content pack on the manager with the hand
// installer; it changes nothing when the same pack is there.
func liveInstallPack(t *testing.T, prefix string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	name := prefix + "-manager"
	for _, args := range [][]string{
		{"cp", "../../../../contrib/wazuh", name + ":/tmp/neodesk-alerts-pack"},
		{"exec", name, "bash", "/tmp/neodesk-alerts-pack/install.sh", "--yes", "--restart"},
	} {
		if out, err := liveDocker(ctx, nil, args...); err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, out)
		}
	}
	// A restart of the manager (Wazuh before 4.13) takes up to half a
	// minute until the API answers again
	time.Sleep(5 * time.Second)
}
