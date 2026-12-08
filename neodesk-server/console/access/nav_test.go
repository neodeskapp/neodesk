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

// oldPage is a page of the navigation before the three areas (main at
// 8afdd2dac, NavSections), with the check its route uses. The pages with
// tabs that the new navigation splits (Add computers, the audit log,
// Billing) are listed per tab, each with the check the page asked for it.
type oldPage struct {
	page        string
	rule        navRule
	permissions []string
	role        string
}

func perm(permissions ...string) oldPage {
	return oldPage{rule: navPermission, permissions: permissions}
}

func (p oldPage) named(page string) oldPage { p.page = page; return p }

var (
	always    = oldPage{rule: navAlways}
	adminRole = oldPage{rule: navAdminRole}
)

// oldPages is today's navigation as data: 52 pages, with Add computers (7
// tabs, lib/devices-area/add-computers.ts), the audit log (3 tabs) and
// Billing (3 tabs) by tab.
var oldPages = []oldPage{
	// Devices
	always.named("dashboard"),
	perm("device.view").named("devices"),
	perm("enrollment.approve").named("registrations"),
	perm("enrollment.approve").named("devices-add:invites"),
	perm("enrollment.manage").named("devices-add:tokens"),
	perm("enrollment.approve").named("devices-add:pairing"),
	adminRole.named("devices-add:companion"),
	perm("enrollment.manage").named("devices-add:silent-install"),
	perm("enrollment.approve").named("devices-add:server"),
	always.named("devices-add:manual"),
	perm("device.connect").named("remote"),
	perm("device.view").named("inventory"),
	perm("device.view").named("network"),
	perm("device.view").named("sites"),
	perm("device.view").named("address-books"),
	perm("org.manage_devices").named("fleet"),
	perm("cdap.view").named("cdap"),
	// Support
	perm("device.view").named("help-requests"),
	perm("device.connect").named("quick-support-feedback"),
	perm("device.view").named("tickets"),
	perm("chat.support", "chat.team").named("chat"),
	perm("device.connect").named("toolkit"),
	// People
	perm("user.view").named("users"),
	perm("org.create", "org.edit", "org.manage_users").named("organizations"),
	{page: "permissions", rule: navSuperAdmin},
	// Activity
	perm("audit.view").named("security-audit:audit"),
	perm("audit.view").named("security-audit:events"),
	perm("audit.view").named("security-audit:forwarding"),
	perm("audit.view").named("security-checks"),
	perm("audit.view").named("activity"),
	perm("recording.view").named("recordings"),
	perm("audit.view").named("reports"),
	perm("billing.view").named("billing:packages"),
	perm("billing.view").named("billing:sessions"),
	perm("billing.view").named("billing:reports"),
	// Rules
	adminRole.named("policies"),
	perm("server.config").named("automation"),
	perm("server.config").named("resource-control"),
	perm("server.config").named("dataguard"),
	adminRole.named("attestation"),
	// Server
	perm("server.config").named("server-management:overview"),
	perm("server.config").named("scaling"),
	perm("server.config").named("server-backups"),
	perm("server.config").named("server-updates"),
	perm("server.config").named("server-config-files"),
	perm("server.attestation").named("server-attestation"),
	// Settings
	always.named("settings:general"),
	perm("server.config").named("settings:auth"),
	perm("server.config").named("settings:ldap"),
	perm("server.config").named("settings:sso"),
	perm("server.config").named("settings:joining"),
	always.named("settings:branding"),
	always.named("settings:brand"),
	perm("server.config").named("settings:email"),
	perm("server.config").named("settings:time"),
	perm("server.config").named("settings:meshcentral"),
	perm("server.config").named("settings:quicksupport"),
	perm("server.config", "recording.manage").named("settings:recordings"),
	perm("server.config").named("settings:integrations"),
	perm("device.fields_edit").named("settings:device-fields"),
	perm("server.config").named("languages"),
	{page: "cdap-studio", rule: navRoleOrSuper, role: "operator"},
	// Outside the menu until now: Wazuh, linked from Settings, Integrations
	perm("server.config").named("settings:wazuh"),
}

// menuExceptions are the pages every account (or audit.view) may open but
// the new menu shows only to the people who may change them: a further
// check on top of the page's own.
var menuExceptions = map[string][]string{
	"settings:general":          {"server.config"},
	"settings:brand":            {"server.config", "branding.edit"},
	"settings:branding":         {"server.config", "branding.edit"},
	"security-audit:forwarding": {"server.config"},
}

func (p oldPage) visible(role string) bool {
	return p.allows(NavInput{
		Can:          func(name string) bool { return RoleHasPermission(role, name) },
		IsSuperAdmin: IsSuperAdminRole(role),
		Role:         role,
	})
}

// allows is the old page's check for an account, as its route made it.
func (p oldPage) allows(in NavInput) bool {
	switch p.rule {
	case navAlways:
		return true
	case navPermission:
		for _, permission := range p.permissions {
			if in.Can != nil && in.Can(permission) {
				return true
			}
		}
		return false
	case navAdminRole:
		return IsAdminRole(in.Role)
	case navRoleOrSuper:
		return in.Role == p.role || IsSuperAdminRole(in.Role)
	case navSuperAdmin:
		return in.IsSuperAdmin
	}
	return false
}

func oldPagesFor(role string) map[string]bool {
	want := map[string]bool{}
	for _, p := range oldPages {
		if !p.visible(role) {
			continue
		}
		if needs, ok := menuExceptions[p.page]; ok {
			if !(perm(needs...)).visible(role) {
				continue
			}
		}
		want[p.page] = true
	}
	return want
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func diffPages(got, want map[string]bool) (missing, extra []string) {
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
	return missing, extra
}

// Every seeded role reaches through the three areas exactly the pages it
// reached through the old navigation, apart from the four menu exceptions.
func TestNavMatchesOldPagesPerRole(t *testing.T) {
	if len(oldPages) != 63 {
		t.Fatalf("%d old pages and tabs, want 52 pages with Add computers, the audit log and Billing by tab, and Wazuh", len(oldPages))
	}
	roles := []string{"super_admin", "admin", "server_admin", "global_admin", "operator", "viewer", "guest_issuer", "pro"}
	for _, role := range roles {
		got, want := tabsFor(role), oldPagesFor(role)
		if missing, extra := diffPages(got, want); len(missing)+len(extra) > 0 {
			t.Errorf("%s: missing %v, extra %v", role, missing, extra)
		}
	}
	// Every old page is somewhere in the menu: an unknown role with every
	// permission and super admin rights sees all of them
	all := BuildNav(NavInput{Can: func(string) bool { return true }, IsSuperAdmin: true, Role: "super_admin"})
	got := map[string]bool{}
	for _, area := range all.Areas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				if got[tab.Page] {
					t.Errorf("%s is in the menu twice", tab.Page)
				}
				got[tab.Page] = true
			}
		}
	}
	want := map[string]bool{}
	for _, p := range oldPages {
		want[p.page] = true
	}
	if missing, extra := diffPages(got, want); len(missing)+len(extra) > 0 {
		t.Errorf("every page: missing %v, extra %v", missing, extra)
	}
}

// The menu shows each tab exactly to the accounts its old page let in, and
// an exception only narrows that: the tab asks the old check and the
// exception's together. Every tab is tried with every set of the
// permissions it, its page and its exception name, as each role and as a
// super admin, so a check changed in one place and not in the other
// fails here whatever the seeded roles hold.
func TestNavTabsKeepTheirChecks(t *testing.T) {
	old := map[string]oldPage{}
	for _, p := range oldPages {
		old[p.page] = p
	}
	roles := []string{"", "super_admin", "admin", "server_admin", "global_admin", "operator", "viewer", "guest_issuer", "pro"}
	for _, area := range NavAreas {
		for _, entry := range area.Entries {
			for _, tab := range entry.Tabs {
				p, ok := old[tab.Page]
				if !ok {
					t.Errorf("%s: not one of today's pages", tab.Page)
					continue
				}
				needs := menuExceptions[tab.Page]
				names := map[string]bool{}
				for _, list := range [][]string{tab.permissions, p.permissions, needs} {
					for _, name := range list {
						names[name] = true
					}
				}
				perms := sortedKeys(names)
				for mask := 0; mask < 1<<len(perms); mask++ {
					held := map[string]bool{}
					for i, name := range perms {
						held[name] = mask&(1<<i) != 0
					}
					for _, role := range roles {
						for _, super := range []bool{false, true} {
							in := NavInput{Can: func(name string) bool { return held[name] }, IsSuperAdmin: super, Role: role}
							want := p.allows(in) && (needs == nil || perm(needs...).allows(in))
							if got := tab.visible(in); got != want {
								t.Errorf("%s as %q (super %v) holding %v: menu %v, its page and exception %v", tab.Page, role, super, held, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// An account with server.config and without audit.view may not open the
// audit log page, so it gets no Log forwarding in the menu.
func TestLogForwardingNeedsTheAuditLog(t *testing.T) {
	for _, c := range []struct {
		perms []string
		want  bool
	}{
		{[]string{"server.config"}, false},
		{[]string{"audit.view"}, false},
		{[]string{"server.config", "audit.view"}, true},
	} {
		held := map[string]bool{}
		for _, name := range c.perms {
			held[name] = true
		}
		nav := BuildNav(NavInput{Can: func(name string) bool { return held[name] }, Role: "custom"})
		got := false
		for _, area := range nav.Areas {
			for _, entry := range area.Entries {
				for _, tab := range entry.Tabs {
					got = got || tab.Page == "security-audit:forwarding"
				}
			}
		}
		if got != c.want {
			t.Errorf("holding %v: Log forwarding in the menu %v, want %v", c.perms, got, c.want)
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
