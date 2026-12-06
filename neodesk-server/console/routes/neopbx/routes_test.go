package neopbx_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

const base = "/api/integrations/neopbx"

// fakePBX stands in for NeoPBX's API: its users, extensions, the live
// call state and the call route, with one API token. The numbers come
// from the range Germany keeps for made-up numbers.
type fakePBX struct {
	*httptest.Server

	mu      sync.Mutex
	token   string
	calls   []map[string]string
	ringing bool
}

func newFakePBX(t *testing.T) *fakePBX {
	f := &fakePBX{token: "npt_test_token"}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ok := func(status int, data string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"success":true,"data":` + data + `}`))
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/users":
			ok(200, `{"items":[{"id":"7","email":"clara@fernhill.example"},{"id":"8","email":"other@fernhill.example"}],"total":2,"limit":50,"offset":0}`)
		case "GET /api/extensions":
			ok(200, `{"items":[{"id":"3","number":"200","account_id":"7"},{"id":"4","number":"201","account_id":null}],"total":2,"limit":200,"offset":0}`)
		case "POST /api/calls":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.calls = append(f.calls, b)
			ok(http.StatusCreated, `{"id":"c-1"}`)
		case "GET /api/call-control/state":
			calls := `[]`
			if f.ringing {
				calls = `[{"id":"c-9","state":"ringing","direction":"inbound","from":{"extension":"","name":"","number":"+493023125700"},` +
					`"to":{"extension":"200","name":"Clara Fernhill","number":"200"},"started_at":"2026-12-06T11:00:00+01:00"},` +
					`{"id":"c-10","state":"ringing","direction":"inbound","from":{"extension":"","name":"","number":"+493023125701"},` +
					`"to":{"extension":"201","name":"","number":"201"},"started_at":"2026-12-06T10:00:01.000Z"}]`
			}
			ok(200, `{"connected":true,"calls":`+calls+`,"devices":[],"extensions":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakePBX) madeCalls() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.calls...)
}

func (f *fakePBX) set(fn func(f *fakePBX)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func decode(t *testing.T, a routetest.Answer, into any) {
	t.Helper()
	if a.Status != http.StatusOK {
		t.Fatalf("status %d: %s", a.Status, a.Body)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(a.Body), &env); err != nil {
		t.Fatalf("%s: %v", a.Body, err)
	}
	if err := json.Unmarshal(env.Data, into); err != nil {
		t.Fatalf("%s: %v", env.Data, err)
	}
}

// world is a console with people with phone numbers and their computers,
// and the fake NeoPBX, not linked yet.
func world(t *testing.T) (*routetest.World, *fakePBX) {
	t.Helper()
	db := storetest.Migrated(t)
	api := routetest.NewAPI()
	api.On("GET /api/peers", 200, `{"peers":[`+
		`{"id":"481516234","hostname":"VOGEL-LAPTOP","os":"Windows","user":"nora.vogel","live_online":true},`+
		`{"id":"481516235","hostname":"VOGEL-EMPFANG","os":"Windows","user":"NORA.VOGEL"},`+
		`{"id":"623142","hostname":"HARTMANN-PC","os":"Windows","user":"emil.hartmann"}]}`)
	api.On("GET /api/remote-targets?org_id=&include_disabled=true", 200, `{"targets":[]}`)
	w := routetest.New(t, routetest.Options{DB: db, API: api})
	w.Server.Deps().Integrations.UseGuard(&integrations.Guard{AllowLoopback: true})
	ctx := context.Background()
	for _, row := range [][]any{
		{101, "nora.vogel", "Nora", "Vogel", "nora.vogel@vogel-bau.example", "+49 30 23125700"},
		{102, "emil.hartmann", "Emil", "Hartmann", "emil@hartmann-stb.example", "030 23125701"},
		{103, "no.phone", "", "", "", ""},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO users (id, username, password_hash, role, first_name, last_name, email, phone) VALUES (?, ?, 'x', 'viewer', ?, ?, ?, ?)`, row...); err != nil {
			t.Fatal(err)
		}
	}
	// The admin is the person who calls: its address is Clara's at NeoPBX
	if _, err := db.Exec(ctx, `UPDATE users SET email = 'clara@fernhill.example' WHERE username = 'e2e_admin'`); err != nil {
		t.Fatal(err)
	}
	return w, newFakePBX(t)
}

func link(t *testing.T, w *routetest.World, f *fakePBX) {
	t.Helper()
	a := w.As("admin").Do("PUT", base, `{"enabled":true,"url":"`+f.URL+`","token":"npt_test_token"}`)
	if a.Status != 200 {
		t.Fatalf("link: %d %s", a.Status, a.Body)
	}
}

func TestTheSettingsNeedServerConfigAndNeverShowTheToken(t *testing.T) {
	w, f := world(t)
	admin := w.As("admin")
	if a := w.As("operator").Do("GET", base, ""); a.Status != http.StatusForbidden {
		t.Errorf("operator reads the settings: %d", a.Status)
	}
	if a := w.As("operator").Do("PUT", base, `{"enabled":false}`); a.Status != http.StatusForbidden {
		t.Errorf("operator changes the settings: %d", a.Status)
	}
	if a := admin.Do("PUT", base, `{"enabled":true,"url":"`+f.URL+`"}`); a.Status != http.StatusBadRequest || !strings.Contains(a.Body, `"incomplete"`) {
		t.Errorf("on without a token: %d %s", a.Status, a.Body)
	}
	if a := admin.Do("PUT", base, `{"url":"ftp://pbx.example"}`); a.Status != http.StatusBadRequest || !strings.Contains(a.Body, `"address"`) {
		t.Errorf("an ftp address: %d %s", a.Status, a.Body)
	}
	link(t, w, f)
	a := admin.Do("GET", base, "")
	var v struct {
		Enabled  bool   `json:"enabled"`
		URL      string `json:"url"`
		TokenSet bool   `json:"token_set"`
	}
	decode(t, a, &v)
	if !v.Enabled || v.URL != f.URL || !v.TokenSet || strings.Contains(a.Body, "npt_test_token") {
		t.Errorf("settings %s", a.Body)
	}
	var stored string
	if err := w.DB.QueryRow(context.Background(), "SELECT value FROM settings WHERE key = 'neopbx_link'").Scan(&stored); err != nil || strings.Contains(stored, "npt_test_token") {
		t.Errorf("the stored token is not sealed: %v %s", err, stored)
	}
	// The mask keeps the token; another host drops it, so the link cannot stay on
	if a := admin.Do("PUT", base, `{"token":"********"}`); a.Status != 200 || !strings.Contains(a.Body, `"token_set":true`) {
		t.Errorf("the mask: %d %s", a.Status, a.Body)
	}
	if a := admin.Do("PUT", base, `{"url":"https://pbx.other.example"}`); a.Status != http.StatusBadRequest {
		t.Errorf("a new host keeps the token: %d %s", a.Status, a.Body)
	}
	if a := admin.Do("PUT", base, `{"enabled":false,"url":"https://pbx.other.example"}`); a.Status != 200 || !strings.Contains(a.Body, `"token_set":false`) {
		t.Errorf("a new host: %d %s", a.Status, a.Body)
	}
	found := false
	for _, row := range w.AuditRows() {
		if strings.Contains(row, "neopbx_link_changed") {
			found = true
			if strings.Contains(row, "npt_test_token") {
				t.Errorf("the audit entry holds the token: %s", row)
			}
		}
	}
	if !found {
		t.Errorf("no audit entry: %v", w.AuditRows())
	}
}

func TestTheTestSaysWhetherNeoPBXTakesTheToken(t *testing.T) {
	w, f := world(t)
	link(t, w, f)
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	decode(t, w.As("admin").Do("POST", base+"/test", "{}"), &res)
	if !res.OK {
		t.Errorf("test %+v", res)
	}
	f.set(func(f *fakePBX) { f.token = "npt_another" })
	decode(t, w.As("admin").Do("POST", base+"/test", "{}"), &res)
	if res.OK || res.Error != "sign_in" {
		t.Errorf("a refused token %+v", res)
	}
}

type contact struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	OpenURL string `json:"open_url"`
	Devices []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Online     bool   `json:"online"`
		ConnectURL string `json:"connect_url"`
	} `json:"devices"`
}

func TestContactsFindPeopleByTheirPhoneWithTheirComputers(t *testing.T) {
	w, _ := world(t)
	admin := w.As("admin")
	var page struct {
		Items []contact `json:"items"`
		Total int       `json:"total"`
	}
	decode(t, admin.Do("GET", base+"/contacts?number=%2B493023125700", ""), &page)
	if page.Total != 1 || page.Items[0].Name != "Nora Vogel" || page.Items[0].ID != "101" || !strings.HasSuffix(page.Items[0].OpenURL, "/users/101") {
		t.Fatalf("nora: %+v", page)
	}
	devs := page.Items[0].Devices
	if len(devs) != 2 || devs[0].Name != "VOGEL-LAPTOP" || !devs[0].Online || devs[1].Online ||
		!strings.HasSuffix(devs[0].ConnectURL, "/remote/481516234") {
		t.Errorf("nora's computers %+v", devs)
	}
	// A number written without its country matches
	decode(t, admin.Do("GET", base+"/contacts?number=%2B493023125701", ""), &page)
	if page.Total != 1 || page.Items[0].Name != "Emil Hartmann" || len(page.Items[0].Devices) != 1 {
		t.Errorf("emil: %+v", page)
	}
	decode(t, admin.Do("GET", base+"/contacts?number=%2B493023125799", ""), &page)
	if page.Total != 0 {
		t.Errorf("nobody: %+v", page)
	}
	decode(t, admin.Do("GET", base+"/contacts?q=hartm", ""), &page)
	if page.Total != 1 || page.Items[0].Email != "emil@hartmann-stb.example" {
		t.Errorf("search: %+v", page)
	}
	if a := admin.Do("GET", base+"/contacts?number=030", ""); a.Status != http.StatusBadRequest {
		t.Errorf("a number that is not E.164: %d", a.Status)
	}
	if a := admin.Do("GET", base+"/contacts", ""); a.Status != http.StatusBadRequest {
		t.Errorf("nothing to look for: %d", a.Status)
	}
	if a := w.SignedOut().Do("GET", base+"/contacts?number=%2B493023125700", ""); a.Status != http.StatusUnauthorized {
		t.Errorf("signed out: %d", a.Status)
	}
	// People are accounts: a viewer sees devices but not accounts
	if a := w.As("viewer").Do("GET", base+"/contacts?number=%2B493023125700", ""); a.Status != http.StatusForbidden {
		t.Errorf("viewer: %d %s", a.Status, a.Body)
	}
}

func TestClickToCallUsesThePersonsExtension(t *testing.T) {
	w, f := world(t)
	admin := w.As("admin")
	if a := admin.Do("POST", base+"/call", `{"number":"+49 30 23125700"}`); a.Status != http.StatusConflict || !strings.Contains(a.Body, `"off"`) {
		t.Errorf("without a link: %d %s", a.Status, a.Body)
	}
	link(t, w, f)
	var me struct {
		Enabled   bool   `json:"enabled"`
		Extension string `json:"extension"`
	}
	decode(t, admin.Do("GET", base+"/me", ""), &me)
	if !me.Enabled || me.Extension != "200" {
		t.Errorf("me %+v", me)
	}
	var started struct {
		CallID    string `json:"call_id"`
		Extension string `json:"extension"`
	}
	decode(t, admin.Do("POST", base+"/call", `{"number":"+49 30 23125700"}`), &started)
	if started.CallID != "c-1" || started.Extension != "200" {
		t.Errorf("started %+v", started)
	}
	if made := f.madeCalls(); len(made) != 1 || made[0]["extension_id"] != "3" || made[0]["number"] != "+493023125700" {
		t.Errorf("made %v", made)
	}
	if a := admin.Do("POST", base+"/call", `{"number":"+49 30 <script>"}`); a.Status != http.StatusBadRequest {
		t.Errorf("a number that does not read: %d", a.Status)
	}
	// An account NeoPBX does not know has no extension, until the settings name one
	op := w.As("operator")
	if a := op.Do("POST", base+"/call", `{"number":"+493023125700"}`); a.Status != http.StatusConflict || !strings.Contains(a.Body, `"no_extension"`) {
		t.Errorf("operator without an extension: %d %s", a.Status, a.Body)
	}
	operator := strconv.FormatInt(routetest.RoleIDs["operator"], 10)
	if a := admin.Do("PUT", base, `{"extensions":{"`+operator+`":"201"}}`); a.Status != 200 {
		t.Fatalf("extensions: %d %s", a.Status, a.Body)
	}
	decode(t, op.Do("POST", base+"/call", `{"number":"+493023125700"}`), &started)
	if made := f.madeCalls(); len(made) != 2 || made[1]["extension_id"] != "4" || started.Extension != "201" {
		t.Errorf("operator's call %v, %+v", made, started)
	}
	if a := admin.Do("PUT", base, `{"extensions":{"x":"201"}}`); a.Status != http.StatusBadRequest {
		t.Errorf("an extension for no account: %d", a.Status)
	}
	calls := 0
	for _, row := range w.AuditRows() {
		if strings.Contains(row, "neopbx_call_started") {
			calls++
		}
	}
	if calls != 2 {
		t.Errorf("audit entries of calls: %d in %v", calls, w.AuditRows())
	}
}

func TestAnIncomingCallShowsTheCallerAndTheirComputers(t *testing.T) {
	w, f := world(t)
	admin := w.As("admin")
	var page struct {
		Items []struct {
			CallID    string    `json:"call_id"`
			Number    string    `json:"number"`
			StartedAt string    `json:"started_at"`
			People    []contact `json:"people"`
		} `json:"items"`
	}
	decode(t, admin.Do("GET", base+"/incoming", ""), &page)
	if len(page.Items) != 0 {
		t.Errorf("without a link: %+v", page)
	}
	link(t, w, f)
	decode(t, admin.Do("GET", base+"/incoming", ""), &page)
	if len(page.Items) != 0 {
		t.Errorf("nothing rings: %+v", page)
	}
	f.set(func(f *fakePBX) { f.ringing = true })
	// A save forgets the shared state at once
	if a := admin.Do("PUT", base, `{"enabled":true}`); a.Status != 200 {
		t.Fatal(a.Body)
	}
	decode(t, admin.Do("GET", base+"/incoming", ""), &page)
	if len(page.Items) != 1 || page.Items[0].CallID != "c-9" || page.Items[0].Number != "+493023125700" {
		t.Fatalf("ringing at 200: %+v", page)
	}
	// NeoPBX's time in another offset comes back in UTC with milliseconds
	if got := page.Items[0].StartedAt; got != "2026-12-06T10:00:00.000Z" {
		t.Errorf("started_at %q", got)
	}
	if p := page.Items[0].People; len(p) != 1 || p[0].Name != "Nora Vogel" || len(p[0].Devices) != 2 {
		t.Errorf("the caller %+v", p)
	}
}
