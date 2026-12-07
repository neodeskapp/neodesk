package wazuh_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// hooks is a webhook receiver: the events it was sent.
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
// <version> <dir> --agent), the "done when" of phase 4. Everything is
// switched on from the start: the Wazuh event target in API mode with
// every event it takes, a webhook channel, a rule that opens tickets and
// takes alerts about NeoDesk's events, and the import.
//
//   - Failed sshd logins from an address of this run, fed to the real
//     agent, make Wazuh raise its brute force rule 5763 (level 10). That
//     gives exactly one import, one alert history row, one webhook
//     receipt and one ticket on the device the agent is linked to, also
//     after the second walk read the alert again (it counts it as a
//     duplicate).
//   - Nothing comes back: neither the NeoDesk alert nor its ticket reach
//     the manager's alerts.json or the indexer; their deliveries to the
//     Wazuh target are skipped.
//   - A NeoDesk event of this installation sent to Wazuh comes back as an
//     alert, is imported as this installation's own and raises nothing,
//     even through the rule that sets neodesk_events.
//
// The reader's requests a minute are logged.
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
	adm := newAdmin(t, env)
	// What alerts.json names before this run, and when it began: a stack
	// used before keeps its alerts
	identities := []string{"Wazuh rule 5763, level 10", "Wazuh: sshd"}
	inAlertsJSON := func(id string) string {
		out, err := liveDocker(t.Context(), nil, "exec", prefix+"-manager", "grep", "-c", "-F", id, "/var/ossec/logs/alerts/alerts.json")
		n := strings.TrimSpace(string(out))
		if err != nil && n != "0" {
			t.Fatalf("read alerts.json: %v %s", err, out)
		}
		return n
	}
	before := map[string]string{}
	for _, id := range identities {
		before[id] = inAlertsJSON(id)
	}
	runStart := time.Now().UTC().Add(-time.Minute)

	// The webhook channel the NeoDesk alerts reach
	rec := &hooks{}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	if got := a.Do("POST", "/api/integrations/targets", `{"kind":"webhook","name":"Alerts","url":"`+srv.URL+`","events":["alert.raised"]}`); got.Status/100 != 2 {
		t.Fatalf("webhook target: %d %s", got.Status, got.Body)
	}

	// The connection, its users made by the setup, the pack on the manager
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
	liveInstallPack(t, prefix)
	// The test reads the version the event target needs; the manager may
	// still be restarting after the pack
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(3 * time.Second) {
		got := a.Do("POST", conn+"/test", "{}")
		if got.Status == http.StatusOK && strings.Contains(got.Body, `"ok":true`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("test: %d %s", got.Status, got.Body)
		}
	}

	// The Wazuh event target, with every event it takes
	var events core.EventTarget
	data(t, a.Do("GET", conn+"/events", ""), &events)
	all, _ := json.Marshal(events.EligibleTypes)
	data(t, a.Do("PATCH", conn+"/events", `{"enabled":true,"mode":"api","events":`+string(all)+`}`), &events)
	if events.State != "ready" || len(events.EligibleTypes) < 10 {
		t.Fatalf("event target: %s (%s), %d types", events.State, events.Reason, len(events.EligibleTypes))
	}

	// The manager's restart for the pack makes the agent restart for its
	// shared configuration: wait until it is steady before anything is fed
	liveAgentSteady(t, prefix)

	// The agent linked to its device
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

	// The rules: the brute force rule with a ticket, and one that asks for
	// alerts about NeoDesk's events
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
	bruteForce := rule("SSH brute force", `{"min_level":10,"rule_ids":["5763"],"open_ticket":true,"neodesk_events":true}`)
	neodesk := rule("NeoDesk events", `{"min_level":0,"groups":["neodesk"],"unlinked":true,"neodesk_events":true,"open_ticket":true}`)

	// The import, switched on: the reader starts from now
	var imp core.AlertImport
	data(t, a.Do("PATCH", conn+"/alert-import", `{"enabled":true}`), &imp)
	if !imp.Enabled || imp.MinLevel != 7 || imp.KeepDays != 30 || imp.ReachMinutes != 60 {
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
		if res.Error != "" || res.Stalled != "" {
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

	// Ten failed sshd logins from this run's address, one line at a time:
	// Wazuh's rule 5763 counts eight from one address. Lines written in
	// one burst raised only 5760 on 4.14.11 (analysisd takes them in
	// several threads)
	tag := "198.51.100." + strconv.Itoa(1+rand.IntN(254))
	for i := range 10 {
		line := fmt.Sprintf("%s %s sshd[%d]: Failed password for root from %s port %d ssh2\n",
			time.Now().UTC().Format(time.Stamp), env["WAZUH_AGENT_NAME"], 4100+i, tag, 40100+i)
		if out, err := liveDocker(t.Context(), []byte(line), "exec", "-i", prefix+"-agent", "sh", "-c",
			"cat >> /var/ossec/logs/active-responses.log"); err != nil {
			t.Fatalf("feed the agent: %v %s", err, out)
		}
		time.Sleep(200 * time.Millisecond)
	}
	list := func(filter string) []core.AlertView {
		t.Helper()
		var l core.AlertList
		data(t, a.Do("GET", "/api/integrations/wazuh/alerts?limit=200&"+filter, ""), &l)
		return l.Alerts
	}
	tagged := func() []core.AlertView {
		var out []core.AlertView
		for _, al := range list("rule_id=5763") {
			if strings.Contains(string(al.Data), `"`+tag+`"`) {
				out = append(out, al)
			}
		}
		return out
	}
	for deadline := time.Now().Add(2 * time.Minute); len(tagged()) == 0 && time.Now().Before(deadline); time.Sleep(3 * time.Second) {
		poll()
	}
	got := tagged()
	if len(got) != 1 {
		t.Fatalf("%d imported alerts of rule 5763 from %s", len(got), tag)
	}
	brute := got[0]
	if brute.DeviceID != device || brute.AgentID != agentID || brute.Level != 10 || brute.AboutNeoDesk || brute.Manager == "" ||
		brute.AlertID == "" || brute.Count != 1 || !brute.Live || !contains(brute.Groups, "sshd") {
		t.Errorf("the imported alert: %+v", brute)
	}
	var dev core.AlertList
	data(t, a.Do("GET", "/api/devices/"+device+"/wazuh/alerts?min_level=10", ""), &dev)
	if dev.Total < 1 || dev.Alerts[0].RuleID == "" {
		t.Errorf("the device's alerts: %+v", dev)
	}
	if got := w.As("operator").Do("GET", "/api/devices/"+device+"/wazuh/alerts", ""); got.Status != http.StatusForbidden {
		t.Errorf("without device.security_view: %d", got.Status)
	}

	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(t.Context(), q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// exactly one of each: import, history row, webhook receipt, ticket
	once := func(when string) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); len(rec.raised(bruteForce)) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
		}
		hooked := rec.raised(bruteForce)
		if len(hooked) != 1 || hooked[0].Source != integrations.SourceWazuh || hooked[0].Device == nil || hooked[0].Device.ID != device {
			t.Fatalf("%s: webhook receipts %+v", when, hooked)
		}
		if n := len(tagged()); n != 1 {
			t.Errorf("%s: %d imports", when, n)
		}
		if n := count(`SELECT COUNT(*) FROM alert_history WHERE rule_id = ? AND device_id = ? AND source = 'wazuh'`, bruteForce, device); n != 1 {
			t.Errorf("%s: %d history rows", when, n)
		}
		if n := count(`SELECT COUNT(*) FROM tickets WHERE device_id = ? AND title LIKE 'Wazuh: %'`, device); n != 1 {
			t.Errorf("%s: %d tickets", when, n)
		}
	}
	once("after the import")

	// The second walk rereads the last hour: the alert is a duplicate
	duplicates := 0
	for i := 0; i < 12 && duplicates == 0; i++ {
		if res := poll(); res.Rechecked {
			duplicates += res.Duplicates
		}
		time.Sleep(time.Second)
	}
	if duplicates == 0 {
		t.Fatal("the second walk read no alert again")
	}
	time.Sleep(3 * time.Second)
	once("after the second walk")

	// A NeoDesk event of this installation comes back as its own alert
	// and raises nothing, also through the rule that sets neodesk_events
	claimed := strconv.Itoa(100_000_000 + rand.IntN(800_000_000))
	deps.Integrations.Emit(t.Context(), integrations.Event{Type: integrations.SecurityKeyMismatch,
		Data: map[string]any{"from_ip": "192.0.2.77", "reason": "key_mismatch", "claimed_id": claimed}})
	var own *core.AlertView
	for deadline := time.Now().Add(2 * time.Minute); own == nil && time.Now().Before(deadline); time.Sleep(3 * time.Second) {
		poll()
		for _, al := range list("about_neodesk=yes") {
			if al.OwnEvent && strings.Contains(string(al.Data), claimed) {
				own = &al
				break
			}
		}
	}
	if own == nil {
		t.Fatal("NeoDesk's own key mismatch didn't come back as an alert")
	}
	poll()
	if own.RaiseState != "none" || own.DeviceID != "" {
		t.Errorf("the alert about NeoDesk's own event: %+v", own)
	}
	if n := count(`SELECT COUNT(*) FROM alert_history WHERE rule_id = ?`, neodesk); n != 0 {
		t.Errorf("the rule that sets neodesk_events raised %d alerts from this installation's own events", n)
	}

	// Nothing comes back. The NeoDesk alert and the ticket were never sent
	// to Wazuh: their deliveries to the target are skipped
	var log struct {
		Deliveries []integrations.Delivery `json:"deliveries"`
	}
	data(t, a.Do("GET", conn+"/events/deliveries?limit=200", ""), &log)
	skipped := map[integrations.Type]int{}
	for _, d := range log.Deliveries {
		if d.EventType != integrations.AlertRaised && d.EventType != integrations.TicketCreated {
			continue
		}
		if d.Status != integrations.StatusSkipped {
			t.Errorf("a %s that follows from a Wazuh alert went to Wazuh: %+v", d.EventType, d)
		}
		skipped[d.EventType]++
	}
	if skipped[integrations.AlertRaised] != 1 || skipped[integrations.TicketCreated] != 1 {
		t.Errorf("skipped deliveries %v, want one alert.raised and one ticket.created", skipped)
	}
	// and neither reached the manager's alerts.json nor the indexer: the
	// alert's message names "Wazuh rule 5763, level 10", the ticket's
	// title starts "Wazuh: "
	time.Sleep(10 * time.Second)
	for _, id := range identities {
		if n := inAlertsJSON(id); n != before[id] {
			t.Errorf("alerts.json names %q %s times, %s before this run", id, n, before[id])
		}
	}
	var should []any
	for _, id := range identities {
		for _, field := range []string{"data.neodesk.alert.message", "data.neodesk.ticket.title", "full_log"} {
			should = append(should, map[string]any{"match_phrase": map[string]any{field: id}})
		}
	}
	var res struct {
		TimedOut bool                 `json:"timed_out"`
		Shards   struct{ Failed int } `json:"_shards"`
		Hits     struct {
			Hits []json.RawMessage `json:"hits"`
		} `json:"hits"`
	}
	raw := adm.indexer("POST", "/wazuh-alerts-*/_search", map[string]any{"size": 5, "query": map[string]any{"bool": map[string]any{
		"should": should, "minimum_should_match": 1,
		"filter": map[string]any{"range": map[string]any{"timestamp": map[string]any{"gte": runStart.Format(time.RFC3339)}}}}}})
	if err := json.Unmarshal(raw, &res); err != nil || res.TimedOut || res.Shards.Failed > 0 {
		t.Fatalf("indexer search: %v", err)
	}
	if len(res.Hits.Hits) != 0 {
		t.Errorf("the indexer has the raised alert or its ticket: %s", res.Hits.Hits[0])
	}
	// the search finds what NeoDesk did send: its own key mismatch
	raw = adm.indexer("POST", "/wazuh-alerts-*/_search", map[string]any{"size": 1, "query": map[string]any{"match_phrase": map[string]any{"data.neodesk.security.claimed_id": claimed}}})
	res.Hits.Hits = nil
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Hits.Hits) == 0 {
		t.Errorf("the indexer search found not even NeoDesk's own event: %v %s", err, raw)
	}
}

// liveAgentSteady waits until the fixture's agent has been connected for a
// minute with no shutdown since: a restart of the manager makes an agent
// of Wazuh before 4.13 restart for its shared configuration about 20
// seconds after it reconnects, and in the agent's container (no init) that
// restart takes minutes, while lines fed to it are lost.
func liveAgentSteady(t *testing.T, prefix string) {
	t.Helper()
	agent := prefix + "-agent"
	for deadline := time.Now().Add(8 * time.Minute); ; time.Sleep(5 * time.Second) {
		out, err := liveDocker(t.Context(), nil, "exec", agent, "sh", "-c",
			"date -u '+%Y/%m/%d %H:%M:%S'; tail -n 500 /var/ossec/logs/ossec.log; grep -c \"status='connected'\" /var/ossec/var/run/wazuh-agentd.state; "+
				"find /var/ossec/var/run/wazuh-agentd.state -newermt '20 seconds ago' | wc -l")
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if err == nil && len(lines) >= 3 {
			stamp := func(line string) time.Time {
				if len(line) < 19 {
					return time.Time{}
				}
				at, _ := time.Parse("2006/01/02 15:04:05", line[:19])
				return at
			}
			now := stamp(lines[0])
			var connected, stopped time.Time
			for _, line := range lines[1 : len(lines)-2] {
				switch {
				case strings.Contains(line, "Connected to the server"):
					connected = stamp(line)
				case strings.Contains(line, "Shutdown received"), strings.Contains(line, "restarting due to"), strings.Contains(line, "SIGNAL [(15)"):
					stopped = stamp(line)
				}
			}
			state, fresh := lines[len(lines)-2], lines[len(lines)-1]
			if state == "1" && fresh == "1" && !connected.IsZero() && connected.After(stopped) && now.Sub(connected) >= time.Minute {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent is not steady: %v\n%s", err, out)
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
