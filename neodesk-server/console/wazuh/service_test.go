package wazuh

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// A connection is stored with its defaults and its passwords sealed for
// it; the view masks them, the mask sent back keeps them, an empty one
// removes them. Every column comes back as it was written, on both
// databases (with the signal server's tables, which hold the
// organizations).
func TestConnectionsAreStoredWithSealedPasswords(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		s := testService(t, storetest.Prepare(t, db, storetest.GoServerFirst))
		ctx := t.Context()
		c, err := s.Create(ctx, Input{Name: ptr("Wazuh"), APIURL: ptr("https://wazuh.example.org:55000/"),
			IndexerURL: ptr("https://wazuh.example.org:9200"), APIPassword: ptr("Api-Secr3t."), IndexerPassword: ptr("Idx-Secr3t.")}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(c.ID, "wzc_") || c.Scope != ScopeServer || c.OrgID != "" || !c.Enabled || c.MinLevel != 7 || c.Budget != 30 ||
			c.APIUser != "neodesk" || c.IndexerUser != "neodesk" || c.APIURL != "https://wazuh.example.org:55000" ||
			c.Sync != (SyncSwitches{true, true, true, true, true}) || c.CreatedBy != "admin" {
			t.Errorf("created: %+v", c)
		}
		for _, sealed := range []string{c.APIPasswordSealed, c.IndexerPasswordSealed} {
			if sealed == "" || strings.Contains(sealed, "Secr3t") {
				t.Errorf("stored as %q", sealed)
			}
		}
		// Sealed for its field: the indexer's sealed value does not open as the API's
		if _, err := s.o.Box.Open(sealKind, c.ID, "api_password", c.IndexerPasswordSealed); err == nil {
			t.Error("a sealed password opens for another field")
		}
		v := ViewOf(c)
		raw, _ := json.Marshal(v)
		if v.APIPassword != integrations.Mask || v.IndexerPassword != integrations.Mask || strings.Contains(string(raw), "Secr3t") {
			t.Errorf("view: %s", raw)
		}

		after, changed, err := s.Update(ctx, c.ID, Input{APIPassword: ptr(integrations.Mask), IndexerPassword: ptr(""), MinLevel: ptr(10),
			Budget: ptr(60), DashboardURL: ptr("https://dash.example.org"), Sync: &struct {
				Agents          *bool `json:"agents"`
				Alerts          *bool `json:"alerts"`
				Vulnerabilities *bool `json:"vulnerabilities"`
				SCA             *bool `json:"sca"`
				Inventory       *bool `json:"inventory"`
			}{Alerts: ptr(false)}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(changed, ",") != "dashboard_url,indexer_password,min_level,request_budget_count,sync.alerts" {
			t.Errorf("changed: %v", changed)
		}
		loaded, err := s.Connection(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.APIPasswordSealed != c.APIPasswordSealed || loaded.IndexerPasswordSealed != "" || loaded.MinLevel != 10 ||
			loaded.Budget != 60 || loaded.Sync.Alerts || !loaded.Sync.Agents || loaded.DashboardURL != "https://dash.example.org" ||
			*loaded != *after {
			t.Errorf("loaded: %+v", loaded)
		}
		if cl := clientOf(t, s, loaded); cl.creds.apiPassword != "Api-Secr3t." || cl.creds.indexerPassword != "" {
			t.Errorf("client credentials: %+v", cl.creds)
		}

		// An organization's connection names one that exists
		if _, err := db.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Fernhill', 'fernhill')`); err != nil {
			t.Fatal(err)
		}
		org, _, err := s.Update(ctx, c.ID, Input{Scope: ptr(ScopeOrganization), OrgID: ptr("org1")})
		if err != nil || org.Scope != ScopeOrganization || org.OrgID != "org1" {
			t.Fatalf("organization: %+v %v", org, err)
		}
		if _, _, err := s.Update(ctx, c.ID, Input{OrgID: ptr("nope")}); err == nil {
			t.Error("an organization that does not exist")
		}
		back, _, _ := s.Update(ctx, c.ID, Input{Scope: ptr(ScopeServer)})
		if back.OrgID != "" {
			t.Errorf("a server connection keeps org %q", back.OrgID)
		}

		list, err := s.Connections(ctx)
		if err != nil || len(list) != 1 {
			t.Fatalf("list: %v %v", list, err)
		}
		if _, err := s.Delete(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Connection(ctx, c.ID); err != ErrNotFound {
			t.Errorf("deleted: %v", err)
		}
	})
}

// What a connection takes: https addresses the guard allows, CA
// certificates that are certificates, user names Wazuh takes, levels and
// budgets in range.
func TestConnectionSettingsAreChecked(t *testing.T) {
	s := testService(t, nil)
	s.o.Guard = func() *integrations.Guard { return integrations.DefaultGuard }
	good := func() Input {
		return Input{Name: ptr("Wazuh"), APIURL: ptr("https://10.0.0.5:55000"), IndexerURL: ptr("https://10.0.0.5:9200")}
	}
	if _, err := s.Create(t.Context(), good(), "x"); err != nil {
		t.Fatalf("a Wazuh on the LAN: %v", err)
	}
	for _, tc := range []struct {
		field string
		edit  func(*Input)
	}{
		{"name", func(in *Input) { in.Name = ptr("") }},
		{"api_url", func(in *Input) { in.APIURL = nil }},
		{"api_url", func(in *Input) { in.APIURL = ptr("http://10.0.0.5:55000") }},
		{"api_url", func(in *Input) { in.APIURL = ptr("https://127.0.0.1:55000") }},
		{"api_url", func(in *Input) { in.APIURL = ptr("https://169.254.169.254") }},
		{"api_url", func(in *Input) { in.APIURL = ptr("https://user:pw@10.0.0.5:55000") }},
		{"api_url", func(in *Input) { in.APIURL = ptr("https://10.0.0.5:55000/?x=1") }},
		{"indexer_url", func(in *Input) { in.IndexerURL = ptr("https://localhost:9200") }},
		{"dashboard_url", func(in *Input) { in.DashboardURL = ptr("ftp://dash") }},
		{"api_user", func(in *Input) { in.APIUser = ptr("neo desk") }},
		{"indexer_user", func(in *Input) { in.IndexerUser = ptr(strings.Repeat("a", 65)) }},
		{"ca_certs", func(in *Input) { in.CACerts = ptr("not a certificate") }},
		{"min_level", func(in *Input) { in.MinLevel = ptr(17) }},
		{"request_budget_count", func(in *Input) { in.Budget = ptr(0) }},
		{"request_budget_count", func(in *Input) { in.Budget = ptr(301) }},
		{"scope", func(in *Input) { in.Scope = ptr("device_group") }},
		{"org_id", func(in *Input) { in.Scope = ptr(ScopeOrganization) }},
	} {
		in := good()
		tc.edit(&in)
		_, err := s.Create(t.Context(), in, "x")
		if bad, ok := IsInvalid(err); !ok || bad.Field != tc.field {
			t.Errorf("%s: %v", tc.field, err)
		}
	}
	// Without the key file nothing secret can be stored
	s.o.Box = nil
	in := good()
	in.APIPassword = ptr("pw")
	if _, err := s.Create(t.Context(), in, "x"); err != integrations.ErrNoKey {
		t.Errorf("without a key: %v", err)
	}
}
