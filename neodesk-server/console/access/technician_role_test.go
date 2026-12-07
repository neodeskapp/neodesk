package access

import (
	"strings"
	"testing"
)

// roleNavPages lists the pages BuildNav + PageAllowed gives a default built-in
// role, in navigation order.
func roleNavPages(t *testing.T, role string) []string {
	t.Helper()
	c := roleContext(t, role)
	nav := BuildNav(NavInput{
		Can:          c.HasPermission,
		IsSuperAdmin: IsSuperAdminRole(role),
		Role:         role,
		Allows:       PageAllowed(c.Policy),
	})
	var pages []string
	for _, section := range nav.Sections {
		for _, page := range section.Pages {
			pages = append(pages, page.Page)
		}
	}
	return pages
}

func TestOperatorAndViewerNav(t *testing.T) {
	wantOperator := []string{
		"dashboard", "devices", "remote", "sites", "address-books",
		"help-requests", "quick-support-feedback", "tickets", "chat", "toolkit",
	}
	if got := roleNavPages(t, "operator"); strings.Join(got, ",") != strings.Join(wantOperator, ",") {
		t.Errorf("operator nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantOperator, ","))
	}

	wantViewer := []string{
		"dashboard", "devices", "inventory", "network", "sites", "address-books", "cdap",
		"help-requests", "tickets", "chat",
		"security-audit", "security-checks", "activity", "reports",
	}
	if got := roleNavPages(t, "viewer"); strings.Join(got, ",") != strings.Join(wantViewer, ",") {
		t.Errorf("viewer nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantViewer, ","))
	}
}

func TestOtherBuiltInRolesNav(t *testing.T) {
	wantServerAdmin := []string{
		"dashboard", "devices", "devices-add", "inventory", "network", "sites", "address-books",
		"help-requests", "tickets",
		"users",
		"security-audit", "security-checks", "activity", "reports",
		"policies", "automation", "resource-control", "dataguard", "attestation",
		"server-management:overview", "scaling", "server-backups", "server-updates", "server-config-files", "server-attestation",
		"settings:general", "settings:auth", "settings:ldap", "settings:sso", "settings:joining",
		"settings:branding", "settings:brand", "settings:email", "settings:time", "settings:meshcentral",
		"settings:quicksupport", "settings:recordings", "settings:integrations", "settings:device-fields",
		"languages",
	}
	if got := roleNavPages(t, "server_admin"); strings.Join(got, ",") != strings.Join(wantServerAdmin, ",") {
		t.Errorf("server_admin nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantServerAdmin, ","))
	}

	wantGlobalAdmin := []string{
		"dashboard", "devices", "registrations", "devices-add", "remote", "inventory", "network", "sites", "address-books", "fleet", "cdap",
		"help-requests", "quick-support-feedback", "tickets", "chat", "toolkit",
		"users", "organizations",
		"security-audit", "security-checks", "activity", "recordings", "reports", "billing",
		"policies", "attestation",
		"settings:branding", "settings:brand", "settings:recordings", "cdap-studio",
	}
	if got := roleNavPages(t, "global_admin"); strings.Join(got, ",") != strings.Join(wantGlobalAdmin, ",") {
		t.Errorf("global_admin nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantGlobalAdmin, ","))
	}

	wantGuestIssuer := []string{
		"dashboard", "devices", "sites", "address-books",
		"help-requests", "tickets",
	}
	if got := roleNavPages(t, "guest_issuer"); strings.Join(got, ",") != strings.Join(wantGuestIssuer, ",") {
		t.Errorf("guest_issuer nav:\n got  %s\n want %s", strings.Join(got, ","), strings.Join(wantGuestIssuer, ","))
	}
}
