package console_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

func techWorld(t *testing.T, roles routetest.Overrides) *routetest.World {
	t.Helper()
	api := routetest.NewAPI()
	api.Fallback = func(c routetest.Call) routetest.Reply {
		switch {
		case c.Method == "GET" && (c.Target == "/api/peers" || strings.HasPrefix(c.Target, "/api/peers?")):
			return routetest.Reply{Status: 200, Body: `{"peers":[{"id":"PC1","hostname":"pc-one","online":true}]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/peers/PC1"):
			return routetest.Reply{Status: 200, Body: `{"id":"PC1","hostname":"pc-one","online":true}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/remote-targets"):
			return routetest.Reply{Status: 200, Body: `{"targets":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/billing/check"):
			return routetest.Reply{Status: 200, Body: `{"allowed":true}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/billing/packages"):
			return routetest.Reply{Status: 200, Body: `{"packages":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/fleet/"):
			return routetest.Reply{Status: 200, Body: `{"tasks":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/cdap/"):
			return routetest.Reply{Status: 200, Body: `{"devices":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/tokens"):
			return routetest.Reply{Status: 200, Body: `{"tokens":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/audit/"):
			return routetest.Reply{Status: 200, Body: `{"enabled":true,"total":0,"count":0,"events":[]}`}
		case c.Method == "GET" && c.Target == "/api/health":
			return routetest.Reply{Status: 200, Body: `{"status":"ok"}`}
		case c.Method == "GET" && c.Target == "/api/keys":
			return routetest.Reply{Status: 200, Body: `[]`}
		case c.Method == "GET" && c.Target == "/api/blocklist":
			return routetest.Reply{Status: 200, Body: `{"enabled":true,"count":0,"entries":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/stats"):
			return routetest.Reply{Status: 200, Body: `{"total":1,"online":1,"offline":0}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/help"):
			return routetest.Reply{Status: 200, Body: `{"requests":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/sites"):
			return routetest.Reply{Status: 200, Body: `{"sites":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/address-books"):
			return routetest.Reply{Status: 200, Body: `{"books":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/support/feedback"):
			return routetest.Reply{Status: 200, Body: `{"items":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/support/sessions"):
			return routetest.Reply{Status: 200, Body: `{"sessions":[]}`}
		case c.Method == "GET" && strings.HasPrefix(c.Target, "/api/users"):
			return routetest.Reply{Status: 200, Body: `{"users":[]}`}
		}
		return routetest.Reply{Status: 200, Body: `{}`}
	}
	db := storetest.Prepare(t, storetest.SQLite(t), storetest.GoServerFirst)
	keyDir := t.TempDir()
	pub := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if err := os.WriteFile(filepath.Join(keyDir, "id_ed25519.pub"), []byte(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, ".api_key"), []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := routetest.New(t, routetest.Options{
		DB:    db,
		API:   api,
		Roles: roles,
		Config: func(cfg *config.Config) {
			cfg.PubKeyPath = filepath.Join(keyDir, "id_ed25519.pub")
			cfg.APIKeyPath = filepath.Join(keyDir, ".api_key")
		},
	})
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO device_inventory (device_id, hardware, software) VALUES ('PC1', '{"hostname":"pc-one"}', '{}')`,
		`INSERT INTO network_targets (id, name, host, check_type, enabled) VALUES (1, 'Example', '192.0.2.1', 'ping', 1)`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if got := w.As("super_admin").Do(http.MethodPost, "/api/device-fields", `{"key":"customer","label":"Customer","type":"text"}`); got.Status != http.StatusCreated {
		t.Fatalf("seed device field: %d %s", got.Status, got.Body)
	}
	return w
}

func bootstrapNavPages(t *testing.T, a *routetest.Agent) []string {
	t.Helper()
	got := a.Do(http.MethodGet, "/api/console/bootstrap", "")
	if got.Status != http.StatusOK {
		t.Fatalf("bootstrap: %d %s", got.Status, got.Body)
	}
	var boot struct {
		Nav []struct {
			Pages []struct {
				Page string `json:"page"`
			} `json:"pages"`
		} `json:"nav"`
	}
	if err := json.Unmarshal([]byte(got.Body), &boot); err != nil {
		t.Fatalf("parse bootstrap: %v", err)
	}
	var pages []string
	for _, s := range boot.Nav {
		for _, p := range s.Pages {
			pages = append(pages, p.Page)
		}
	}
	return pages
}

func TestOperatorAndViewerRoutesAndNav(t *testing.T) {
	w := techWorld(t, nil)
	op := w.As("operator")
	vw := w.As("viewer")

	wantOpNav := []string{
		"dashboard", "devices", "remote", "sites", "address-books",
		"help-requests", "quick-support-feedback", "tickets", "chat", "toolkit",
	}
	if got := bootstrapNavPages(t, op); strings.Join(got, ",") != strings.Join(wantOpNav, ",") {
		t.Errorf("operator bootstrap nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantOpNav, ","))
	}

	wantViewerNav := []string{
		"dashboard", "devices", "inventory", "network", "sites", "address-books", "cdap",
		"help-requests", "tickets", "chat",
		"security-audit", "security-checks", "activity", "reports",
	}
	if got := bootstrapNavPages(t, vw); strings.Join(got, ",") != strings.Join(wantViewerNav, ",") {
		t.Errorf("viewer bootstrap nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantViewerNav, ","))
	}

	type check struct {
		method, path, body string
		op, viewer         int
	}
	cases := []check{
		// Support pages kept by operator
		{"GET", "/api/dashboard/client-config", "", 200, 200},
		{"GET", "/api/devices", "", 200, 200},
		{"GET", "/api/inventory/PC1", "", 200, 200},
		{"GET", "/api/devices/PC1/fields", "", 200, 200},
		{"PUT", "/api/devices/PC1/fields", `{"values":{"customer":"Acme"}}`, 200, 403},
		{"GET", "/api/address-books", "", 200, 200},
		{"GET", "/api/sites", "", 200, 200},
		{"GET", "/api/help/requests", "", 200, 200},
		{"GET", "/api/support/feedback", "", 200, 403},
		{"GET", "/api/tickets", "", 200, 200},
		{"GET", "/api/chat/inbox", "", 200, 200},
		{"GET", "/api/users/me/email", "", 200, 200},
		{"GET", "/api/panel/billing/check?device_id=PC1", "", 200, 403},

		// Manage pages kept read-only by viewer, lost by operator
		{"GET", "/api/inventory", "", 403, 200},
		{"GET", "/api/network/targets", "", 403, 200},
		{"GET", "/api/network/monitor/status", "", 403, 200},
		{"POST", "/api/network/targets/1/check", `{}`, 403, 403},
		{"GET", "/api/settings/audit", "", 403, 200},
		{"GET", "/api/panel/security-audit/overview", "", 403, 200},
		{"GET", "/api/activity", "", 403, 200},
		{"GET", "/api/reports/types", "", 403, 200},
		{"GET", "/api/cdap/devices", "", 403, 200},

		// Pages lost by both operator and viewer
		{"GET", "/api/users", "", 403, 403},
		{"GET", "/api/panel/org", "", 403, 403},
		{"GET", "/api/panel/billing/packages", "", 403, 403},
		{"GET", "/api/panel/fleet/tasks", "", 403, 403},
		{"GET", "/api/cdap-studio/flows", "", 403, 403},
		{"GET", "/api/cdap-studio/templates", "", 403, 403},
		{"POST", "/api/cdap-studio/flows", `{"name":"x","flow_json":"{}"}`, 403, 403},
		{"GET", "/api/keys/public", "", 403, 403},
		{"GET", "/api/keys/server-info", "", 403, 403},
		{"GET", "/api/keys/api", "", 403, 403},
		{"GET", "/api/onboard/invites", "", 403, 403},
		{"GET", "/api/panel/tokens", "", 403, 403},
		{"GET", "/api/panel/pairing/codes", "", 403, 403},
		{"GET", "/api/panel/companion/setup", "", 403, 403},
		{"GET", "/api/generator/bundles", "", 403, 403},
		{"POST", "/api/device-fields", `{"key":"asset","label":"Asset","type":"text"}`, 403, 403},
		{"GET", "/api/device-fields/tag-conversion", "", 403, 403},
		{"GET", "/api/settings/public-endpoints", "", 403, 403},
		{"POST", "/api/settings/branding", `{}`, 403, 403},
	}

	for _, c := range cases {
		if got := op.Do(c.method, c.path, c.body); got.Status != c.op {
			t.Errorf("operator %s %s: status %d, want %d (%s)", c.method, c.path, got.Status, c.op, got.Body)
		}
		if got := vw.Do(c.method, c.path, c.body); got.Status != c.viewer {
			t.Errorf("viewer %s %s: status %d, want %d (%s)", c.method, c.path, got.Status, c.viewer, got.Body)
		}
	}
}

func TestOperatorOverrideRestoresPage(t *testing.T) {
	w := techWorld(t, routetest.Overrides{
		"operator": {
			"metrics.view":       true,
			"cdap.command":       true,
			"enrollment.approve": true,
		},
	})
	op := w.As("operator")
	pages := strings.Join(bootstrapNavPages(t, op), ",")
	for _, want := range []string{"inventory", "network", "cdap-studio", "devices-add"} {
		if !strings.Contains(","+pages+",", ","+want+",") {
			t.Errorf("overridden operator nav lacks %s: %s", want, pages)
		}
	}
	for _, path := range []string{"/api/inventory", "/api/network/targets", "/api/cdap-studio/flows", "/api/keys/public"} {
		if got := op.Do(http.MethodGet, path, ""); got.Status != http.StatusOK {
			t.Errorf("overridden operator GET %s: status %d, want 200 (%s)", path, got.Status, got.Body)
		}
	}
}
