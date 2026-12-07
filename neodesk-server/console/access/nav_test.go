package access

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

func navForRole(role string) Nav {
	return BuildNav(NavInput{
		Can:          func(p string) bool { return RoleHasPermission(role, p) },
		IsSuperAdmin: IsSuperAdminRole(role),
		Role:         role,
	})
}

func formatNavTree(nav Nav) []string {
	var out []string
	for _, area := range nav.Areas {
		for _, entry := range area.Entries {
			tabs := make([]string, 0, len(entry.Tabs))
			for _, tab := range entry.Tabs {
				tabs = append(tabs, tab.Page)
			}
			out = append(out, area.ID+"/"+entry.ID+":"+strings.Join(tabs, ","))
		}
	}
	return out
}

func tabsFor(role string) map[string]bool {
	tabs := map[string]bool{}
	for _, area := range navForRole(role).Areas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				tabs[tab.Page] = true
			}
		}
	}
	return tabs
}

// Every seeded role gets its exact areas, entries and tabs.
func TestNavBySeededRole(t *testing.T) {
	fullTree := []string{
		"support/home:dashboard",
		"support/devices:devices,registrations,address-books,sites",
		"support/requests:help-requests,tickets,quick-support-feedback",
		"support/chat:chat",
		"support/sessions:remote,recordings",
		"manage/install:devices-add:invites,devices-add:tokens,devices-add:pairing,devices-add:companion,devices-add:silent-install,devices-add:server,devices-add:manual,settings:joining",
		"manage/people:users,organizations,permissions",
		"manage/rules:policies,automation,resource-control,dataguard,attestation,fleet",
		"manage/monitoring:inventory,network,toolkit,security-checks,activity",
		"manage/reports:reports,security-audit:audit,security-audit:events",
		"manage/billing:billing:packages,billing:sessions,billing:reports",
		"settings/server:settings:general,settings:time,server-management:overview",
		"settings/relays:scaling",
		"settings/signin:settings:auth,settings:ldap,settings:sso",
		"settings/brand:settings:brand,settings:branding,languages",
		"settings/mail:settings:email,settings:integrations,settings:quicksupport",
		"settings/device-options:settings:device-fields,cdap,cdap-studio",
		"settings/recording:settings:recordings",
		"settings/backup:server-backups,server-updates,server-config-files,server-attestation",
		"settings/integrations:settings:meshcentral,settings:wazuh,security-audit:forwarding",
	}
	wantByRole := map[string][]string{
		"super_admin": fullTree,
		"admin":       fullTree,
		"server_admin": {
			"support/home:dashboard",
			"support/devices:devices,address-books,sites",
			"support/requests:help-requests,tickets",
			"manage/install:devices-add:tokens,devices-add:companion,devices-add:silent-install,devices-add:manual,settings:joining",
			"manage/people:users",
			"manage/rules:policies,automation,resource-control,dataguard,attestation",
			"manage/monitoring:inventory,network,security-checks,activity",
			"manage/reports:reports,security-audit:audit,security-audit:events",
			"settings/server:settings:general,settings:time,server-management:overview",
			"settings/relays:scaling",
			"settings/signin:settings:auth,settings:ldap,settings:sso",
			"settings/brand:settings:brand,settings:branding,languages",
			"settings/mail:settings:email,settings:integrations,settings:quicksupport",
			"settings/recording:settings:recordings",
			"settings/backup:server-backups,server-updates,server-config-files,server-attestation",
			"settings/integrations:settings:meshcentral,settings:wazuh,security-audit:forwarding",
		},
		"global_admin": {
			"support/home:dashboard",
			"support/devices:devices,registrations,address-books,sites",
			"support/requests:help-requests,tickets,quick-support-feedback",
			"support/chat:chat",
			"support/sessions:remote,recordings",
			"manage/install:devices-add:invites,devices-add:tokens,devices-add:pairing,devices-add:companion,devices-add:silent-install,devices-add:server,devices-add:manual",
			"manage/people:users,organizations",
			"manage/rules:policies,attestation,fleet",
			"manage/monitoring:inventory,network,toolkit,security-checks,activity",
			"manage/reports:reports,security-audit:audit,security-audit:events",
			"manage/billing:billing:packages,billing:sessions,billing:reports",
			"settings/brand:settings:brand,settings:branding",
			"settings/device-options:settings:device-fields,cdap",
			"settings/recording:settings:recordings",
			"settings/integrations:security-audit:forwarding",
		},
		"operator": {
			"support/home:dashboard",
			"support/devices:devices,address-books,sites",
			"support/requests:help-requests,tickets,quick-support-feedback",
			"support/chat:chat",
			"support/sessions:remote",
			"manage/install:devices-add:manual",
			"manage/people:users",
			"manage/rules:fleet",
			"manage/monitoring:inventory,network,toolkit,security-checks,activity",
			"manage/reports:reports,security-audit:audit,security-audit:events",
			"manage/billing:billing:packages,billing:sessions,billing:reports",
			"settings/device-options:settings:device-fields,cdap,cdap-studio",
			"settings/integrations:security-audit:forwarding",
		},
		"viewer": {
			"support/home:dashboard",
			"support/devices:devices,address-books,sites",
			"support/requests:help-requests,tickets",
			"support/chat:chat",
			"manage/install:devices-add:manual",
			"manage/monitoring:inventory,network,security-checks,activity",
			"manage/reports:reports,security-audit:audit,security-audit:events",
			"settings/device-options:cdap",
			"settings/integrations:security-audit:forwarding",
		},
		"guest_issuer": {
			"support/home:dashboard",
			"support/devices:devices,address-books,sites",
			"support/requests:help-requests,tickets",
			"manage/install:devices-add:manual",
			"manage/monitoring:inventory,network",
		},
		"pro": {
			"support/home:dashboard",
			"manage/install:devices-add:manual",
		},
	}

	seededRoles := []string{"super_admin", "admin", "server_admin", "global_admin", "operator", "viewer", "guest_issuer", "pro"}
	for _, role := range seededRoles {
		got := formatNavTree(navForRole(role))
		want := wantByRole[role]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %v\n want %v", role, got, want)
		}
	}

	// Area ids and icons stay the three rail areas.
	var areaSummary []string
	for _, area := range navForRole("super_admin").Areas {
		areaSummary = append(areaSummary, area.ID+":"+area.Icon)
	}
	if strings.Join(areaSummary, ",") != "support:support_agent,manage:tune,settings:settings" {
		t.Errorf("areas = %v", areaSummary)
	}
}

// Equivalence against the 52-page navigation before the shell overhaul:
// every seeded role reaches the exact same underlying pages through NavAreas
// as through the old navigation, apart from the three Settings exceptions
// (settings:general needs server.config; settings:brand and settings:branding
// need server.config or branding.edit) and the newly surfaced settings:wazuh
// tab (server.config).
func TestNavMatchesOldPagesPerRole(t *testing.T) {
	type oldPage struct {
		page        string
		rule        navRule
		permissions []string
		role        string
	}
	oldPages := []oldPage{
		// Devices (11)
		{page: "dashboard", rule: navAlways},
		{page: "devices", rule: navPermission, permissions: []string{"device.view"}},
		{page: "registrations", rule: navPermission, permissions: []string{"enrollment.approve"}},
		{page: "devices-add", rule: navAlways},
		{page: "remote", rule: navPermission, permissions: []string{"device.connect"}},
		{page: "inventory", rule: navPermission, permissions: []string{"device.view"}},
		{page: "network", rule: navPermission, permissions: []string{"device.view"}},
		{page: "sites", rule: navPermission, permissions: []string{"device.view"}},
		{page: "address-books", rule: navPermission, permissions: []string{"device.view"}},
		{page: "fleet", rule: navPermission, permissions: []string{"org.manage_devices"}},
		{page: "cdap", rule: navPermission, permissions: []string{"cdap.view"}},
		// Support (5)
		{page: "help-requests", rule: navPermission, permissions: []string{"device.view"}},
		{page: "quick-support-feedback", rule: navPermission, permissions: []string{"device.connect"}},
		{page: "tickets", rule: navPermission, permissions: []string{"device.view"}},
		{page: "chat", rule: navPermission, permissions: []string{"chat.support", "chat.team"}},
		{page: "toolkit", rule: navPermission, permissions: []string{"device.connect"}},
		// People (3)
		{page: "users", rule: navPermission, permissions: []string{"user.view"}},
		{page: "organizations", rule: navPermission, permissions: []string{"org.create", "org.edit", "org.manage_users"}},
		{page: "permissions", rule: navSuperAdmin},
		// Activity (6)
		{page: "security-audit", rule: navPermission, permissions: []string{"audit.view"}},
		{page: "security-checks", rule: navPermission, permissions: []string{"audit.view"}},
		{page: "activity", rule: navPermission, permissions: []string{"audit.view"}},
		{page: "recordings", rule: navPermission, permissions: []string{"recording.view"}},
		{page: "reports", rule: navPermission, permissions: []string{"audit.view"}},
		{page: "billing", rule: navPermission, permissions: []string{"billing.view"}},
		// Rules (5)
		{page: "policies", rule: navAdminRole},
		{page: "automation", rule: navPermission, permissions: []string{"server.config"}},
		{page: "resource-control", rule: navPermission, permissions: []string{"server.config"}},
		{page: "dataguard", rule: navPermission, permissions: []string{"server.config"}},
		{page: "attestation", rule: navAdminRole},
		// Server (6)
		{page: "server-management:overview", rule: navPermission, permissions: []string{"server.config"}},
		{page: "scaling", rule: navPermission, permissions: []string{"server.config"}},
		{page: "server-backups", rule: navPermission, permissions: []string{"server.config"}},
		{page: "server-updates", rule: navPermission, permissions: []string{"server.config"}},
		{page: "server-config-files", rule: navPermission, permissions: []string{"server.config"}},
		{page: "server-attestation", rule: navPermission, permissions: []string{"server.attestation"}},
		// Settings (16)
		{page: "settings:general", rule: navAlways},
		{page: "settings:auth", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:ldap", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:sso", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:joining", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:branding", rule: navAlways},
		{page: "settings:brand", rule: navAlways},
		{page: "settings:email", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:time", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:meshcentral", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:quicksupport", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:recordings", rule: navPermission, permissions: []string{"server.config", "recording.manage"}},
		{page: "settings:integrations", rule: navPermission, permissions: []string{"server.config"}},
		{page: "settings:device-fields", rule: navPermission, permissions: []string{"device.fields_edit"}},
		{page: "languages", rule: navPermission, permissions: []string{"server.config"}},
		{page: "cdap-studio", rule: navRoleOrSuper, role: "operator"},
	}
	if len(oldPages) != 52 {
		t.Fatalf("expected 52 legacy pages, have %d", len(oldPages))
	}

	// Tabs that belong to one multi-tab page collapse to that page key for
	// comparison with the 52-page list.
	collapse := func(page string) string {
		switch {
		case strings.HasPrefix(page, "devices-add:"):
			return "devices-add"
		case strings.HasPrefix(page, "security-audit:"):
			return "security-audit"
		case strings.HasPrefix(page, "billing:"):
			return "billing"
		default:
			return page
		}
	}

	oldVisible := func(p oldPage, role string) bool {
		switch p.rule {
		case navAlways:
			return true
		case navPermission:
			for _, perm := range p.permissions {
				if RoleHasPermission(role, perm) {
					return true
				}
			}
			return false
		case navAdminRole:
			return IsAdminRole(role)
		case navRoleOrSuper:
			return role == p.role || IsSuperAdminRole(role)
		case navSuperAdmin:
			return IsSuperAdminRole(role)
		}
		return false
	}

	sortedKeys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	roles := []string{"super_admin", "admin", "server_admin", "global_admin", "operator", "viewer", "guest_issuer", "pro"}
	for _, role := range roles {
		want := map[string]bool{}
		for _, p := range oldPages {
			if !oldVisible(p, role) {
				continue
			}
			// Three Settings exceptions:
			// - General needs server.config
			// - Branding and Appearance need server.config or branding.edit
			if p.page == "settings:general" && !RoleHasPermission(role, "server.config") {
				continue
			}
			if (p.page == "settings:brand" || p.page == "settings:branding") &&
				!RoleHasPermission(role, "server.config") && !RoleHasPermission(role, "branding.edit") {
				continue
			}
			want[p.page] = true
		}
		// Newly surfaced Wazuh tab in Settings › Integrations.
		if RoleHasPermission(role, "server.config") {
			want["settings:wazuh"] = true
		}

		got := map[string]bool{}
		for page := range tabsFor(role) {
			got[collapse(page)] = true
		}

		if !reflect.DeepEqual(sortedKeys(got), sortedKeys(want)) {
			var missing, extra []string
			for k := range want {
				if !got[k] {
					missing = append(missing, k)
				}
			}
			for k := range got {
				if !want[k] {
					extra = append(extra, k)
				}
			}
			sort.Strings(missing)
			sort.Strings(extra)
			t.Errorf("%s page mismatch: missing=%v extra=%v", role, missing, extra)
		}
	}

	// Also verify every tab of the three multi-tab pages is present for a
	// full super admin, so dropping any single tab breaks this test too.
	full := tabsFor("super_admin")
	for _, tab := range []string{
		"devices-add:invites", "devices-add:tokens", "devices-add:pairing",
		"devices-add:companion", "devices-add:silent-install", "devices-add:server", "devices-add:manual",
		"security-audit:audit", "security-audit:events", "security-audit:forwarding",
		"billing:packages", "billing:sessions", "billing:reports",
	} {
		if !full[tab] {
			t.Errorf("super_admin missing tab %s", tab)
		}
	}
}

func TestNavGuardEdgeCases(t *testing.T) {
	// Without a role, role-guarded tabs stay hidden whatever the permission check says.
	nav := BuildNav(NavInput{Can: func(string) bool { return true }})
	for _, area := range nav.Areas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				if tab.Page == "policies" || tab.Page == "attestation" || tab.Page == "devices-add:companion" || tab.Page == "cdap-studio" || tab.Page == "permissions" {
					t.Errorf("without a role the navigation shows %s", tab.Page)
				}
			}
		}
	}
	// Without a permission check, permission-guarded tabs stay hidden.
	nav = BuildNav(NavInput{Role: "viewer"})
	for _, area := range nav.Areas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				if tab.Page == "devices" || tab.Page == "chat" || tab.Page == "settings:general" {
					t.Errorf("without a permission check the navigation shows %s", tab.Page)
				}
			}
		}
	}
	// No server terminal and Platform support stays out of the menu.
	for _, role := range []string{"super_admin", "admin", "server_admin"} {
		tabs := tabsFor(role)
		if tabs["server-management:terminal"] {
			t.Errorf("%s sees the server terminal", role)
		}
		if !tabs["server-management:overview"] {
			t.Errorf("%s does not see server-management:overview", role)
		}
		if tabs["cross-platform"] {
			t.Errorf("%s sees cross-platform in the menu", role)
		}
	}
	// Remote sessions opens inside the console.
	for _, area := range navForRole("admin").Areas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				if tab.Page != "remote" {
					continue
				}
				if tab.Href != "/remote/sessions" || tab.External {
					t.Errorf("remote: href %q, external %v; want /remote/sessions inside the console", tab.Href, tab.External)
				}
				return
			}
		}
	}
	t.Fatal("no remote tab in the navigation")
}

func TestNavActiveSelection(t *testing.T) {
	admin := NavInput{Can: func(string) bool { return true }, IsSuperAdmin: true, Role: "admin"}
	if nav := BuildNav(admin); nav.ActiveArea != nil || nav.ActiveEntry != nil || nav.ActiveTab != nil {
		t.Error("nothing is active without a current page")
	}

	for _, c := range []struct {
		page, tab         string
		area, entry, want string
	}{
		{"dashboard", "", "support", "home", "dashboard"},
		{"devices", "", "support", "devices", "devices"},
		{"registrations", "", "support", "devices", "registrations"},
		{"devices-add", "", "manage", "install", "devices-add:invites"},
		{"devices-add", "pairing", "manage", "install", "devices-add:pairing"},
		{"devices-add", "agents", "manage", "install", "devices-add:companion"},
		{"devices-add", "receiver", "manage", "install", "devices-add:silent-install"},
		{"keys", "", "manage", "install", "devices-add:manual"},
		{"tokens", "", "manage", "install", "devices-add:tokens"},
		{"pairing", "", "manage", "install", "devices-add:pairing"},
		{"agents", "", "manage", "install", "devices-add:companion"},
		{"generator", "", "manage", "install", "devices-add:companion"},
		{"settings", "joining", "manage", "install", "settings:joining"},
		{"security-audit", "", "manage", "reports", "security-audit:audit"},
		{"security-audit", "events", "manage", "reports", "security-audit:events"},
		{"security-audit", "forwarding", "settings", "integrations", "security-audit:forwarding"},
		{"billing", "", "manage", "billing", "billing:packages"},
		{"billing", "sessions", "manage", "billing", "billing:sessions"},
		{"billing", "reports", "manage", "billing", "billing:reports"},
		{"commercialization", "", "manage", "billing", "billing:packages"},
		{"commercialization", "sessions", "manage", "billing", "billing:sessions"},
		{"settings", "", "settings", "server", "settings:general"},
		{"settings", "branding", "settings", "brand", "settings:branding"},
		{"server-management", "", "settings", "server", "server-management:overview"},
		{"server-management", "files", "settings", "server", "server-management:overview"},
		{"server-management", "services", "settings", "server", "server-management:overview"},
		{"settings:wazuh", "", "settings", "integrations", "settings:wazuh"},
		{"settings:wazuh:alerts", "", "settings", "integrations", "settings:wazuh"},
	} {
		in := admin
		in.CurrentPage, in.CurrentTab = c.page, c.tab
		in.T = func(key string) string { return "<" + key + ">" }
		nav := BuildNav(in)
		if nav.ActiveArea == nil || nav.ActiveEntry == nil || nav.ActiveTab == nil {
			t.Errorf("%s/%s: nothing active", c.page, c.tab)
			continue
		}
		if nav.ActiveArea.ID != c.area || nav.ActiveEntry.ID != c.entry || nav.ActiveTab.Page != c.want {
			t.Errorf("%s/%s: got %s/%s/%s, want %s/%s/%s",
				c.page, c.tab,
				nav.ActiveArea.ID, nav.ActiveEntry.ID, nav.ActiveTab.Page,
				c.area, c.entry, c.want)
		}
		if !strings.HasPrefix(nav.ActiveArea.Text, "<") || !strings.HasPrefix(nav.ActiveEntry.Text, "<") || !strings.HasPrefix(nav.ActiveTab.Text, "<") {
			t.Errorf("texts are not translated: %q, %q, %q", nav.ActiveArea.Text, nav.ActiveEntry.Text, nav.ActiveTab.Text)
		}
	}

	// Bare /devices/add for an account without enrollment permissions marks Manual setup.
	op := BuildNav(NavInput{
		Can: func(p string) bool { return RoleHasPermission("operator", p) }, Role: "operator",
		CurrentPage: "devices-add",
	})
	if op.ActiveTab == nil || op.ActiveTab.Page != "devices-add:manual" {
		t.Errorf("operator bare /devices/add active = %+v, want devices-add:manual", op.ActiveTab)
	}
}

// The policy hides the tabs whose section the account may not read, drops
// empty entries and areas, and shifts an entry's href to its first visible tab.
func TestPageAllowed(t *testing.T) {
	policy := &Policy{}
	for _, key := range catalogKeys() {
		policy.Sections.Set(key, SectionAccess{Access: LevelRead})
	}
	policy.Sections.Set("users", SectionAccess{Access: LevelNone})
	policy.Sections.Set("settings", SectionAccess{Access: LevelNone})
	policy.Sections.Set("registrations", SectionAccess{Access: LevelNone})
	policy.Sections.Set("devices", SectionAccess{Access: LevelNone})
	policy.Sections.Set("dashboard", SectionAccess{Access: LevelWrite})

	admin := NavInput{Can: func(string) bool { return true }, IsSuperAdmin: true, Role: "admin", Allows: PageAllowed(policy)}
	nav := BuildNav(admin)
	shown := map[string]bool{}
	entryHref := map[string]string{}
	for _, area := range nav.Areas {
		for _, entry := range area.Entries {
			entryHref[entry.ID] = entry.Href
			for _, tab := range entry.Tabs {
				shown[tab.Page] = true
			}
		}
	}
	for tab, want := range map[string]bool{
		"dashboard": true,
		"devices":   false, "inventory": false, // devices section is none
		"registrations":      false, // registrations section is none
		"address-books":      true,  // no section
		"users":              false, // users section is none
		"organizations":      true,
		"settings:general":   true, // no section since F1
		"server-backups":     true,
		"policies":           true,
		"settings:brand":     true,
		"devices-add:manual": true,
		"server-attestation": true,
		"billing:packages":   true,
	} {
		if shown[tab] != want {
			t.Errorf("tab %s shown %v, want %v", tab, shown[tab], want)
		}
	}
	// Devices lost All devices and Waiting to join, so its href shifts to Address books.
	if entryHref["devices"] != "/address-books" {
		t.Errorf("devices entry href = %q, want /address-books", entryHref["devices"])
	}
	// People lost Users, so its href shifts to Organizations.
	if entryHref["people"] != "/organizations" {
		t.Errorf("people entry href = %q, want /organizations", entryHref["people"])
	}

	// A policy that hides dashboard on a pro account leaves only one area (Manage).
	proPolicy := &Policy{}
	proPolicy.Sections.Set("dashboard", SectionAccess{Access: LevelNone})
	proNav := BuildNav(NavInput{
		Can:    func(p string) bool { return RoleHasPermission("pro", p) },
		Role:   "pro",
		Allows: PageAllowed(proPolicy),
	})
	if len(proNav.Areas) != 1 || proNav.Areas[0].ID != "manage" {
		t.Errorf("restricted pro areas = %+v, want only manage", proNav.Areas)
	}

	// Without a policy every tab passes.
	if !PageAllowed(nil)(NavTab{Href: "/users"}) {
		t.Error("no policy must hide nothing")
	}
	// A policy without the section hides its tabs.
	if PageAllowed(&Policy{})(NavTab{Href: "/users"}) {
		t.Error("a policy without the section must hide its tabs")
	}
}

func TestAccessFor(t *testing.T) {
	if AccessFor(nil) != nil {
		t.Fatal("no policy: null")
	}
	if got := jsJSON(t, AccessFor(nil)); got != "null" {
		t.Fatalf("no policy as JSON: %s", got)
	}
	policy := &Policy{}
	policy.Sections.Set("dashboard", SectionAccess{Access: "WRITE"})
	policy.Sections.Set("devices", SectionAccess{Access: "bogus"})
	access := AccessFor(policy)
	body := jsJSON(t, access)
	wantStart := `{"sections":{"dashboard":"write","devices":"none"},"pages":[{"path":"/","section":"dashboard"},{"prefix":"/inventory","section":"devices"},`
	if !strings.HasPrefix(body, wantStart) {
		t.Errorf("access starts with\n %s", body[:len(wantStart)+10])
	}
	if !strings.Contains(body, `"catalog":[{"key":"dashboard","read":"device.view","write":null},{"key":"devices","read":"device.view","write":"device.edit"},`) {
		t.Errorf("catalog: %s", body)
	}
	if strings.Count(body, `{"key":"toolkit",`) != 1 || len(access.Catalog) != len(Catalog) || strings.Contains(body, `"prefix":"/api/`) {
		t.Error("the catalog is sent as it is, toolkit once; the pages hold no API rule")
	}
	if level, ok := access.Sections.Get("dashboard"); !ok || level != LevelWrite {
		t.Errorf("dashboard level: %q", level)
	}
}

func TestBootstrapNavShape(t *testing.T) {
	nav := BuildNav(NavInput{
		Can:  func(p string) bool { return p == "enrollment.approve" || p == "chat.support" },
		Role: "viewer",
	}).Bootstrap()
	body := jsJSON(t, nav[0])
	want := `{"id":"support","icon":"support_agent","text":"nav.section_support","entries":[` +
		`{"id":"home","text":"nav.dashboard","href":"/","countId":null,"tabs":[` +
		`{"page":"dashboard","href":"/","text":"nav.dashboard","keywords":"home overview dashboard start","external":false,"countId":null}]},` +
		`{"id":"devices","text":"nav.devices","href":"/registrations","countId":"reg-sidebar-badge","tabs":[` +
		`{"page":"registrations","href":"/registrations","text":"nav.registrations","keywords":"waiting to join join requests enrollment approve new device registration pending","external":false,"countId":"reg-sidebar-badge"}]},` +
		`{"id":"chat","text":"nav.chat","href":"/chat","countId":"chat-unread","tabs":[` +
		`{"page":"chat","href":"/chat","text":"nav.chat","keywords":"chat messages support team","external":false,"countId":"chat-unread"}]}]}`
	if body != want {
		t.Errorf("first area:\n got  %s\n want %s", body, want)
	}
	if len(nav) != 2 || nav[1].ID != "manage" || nav[1].Entries[0].ID != "install" || nav[1].Entries[0].Href != "/devices/add?tab=invites" {
		t.Errorf("second area: %+v", nav[1])
	}
}
