package access

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The web app's unit tests draw the shell and search it with the
// navigation a super admin and a viewer get (web-ui/tests/fixtures). They
// must be what the server sends, keywords included, or the search tests
// prove nothing about the real menu. UPDATE_NAV_FIXTURES=1 writes them.
func TestWebNavFixturesAreTheServersNav(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "static", "files", "lang", "en.json"))
	if err != nil {
		t.Fatal(err)
	}
	var en map[string]any
	if err := json.Unmarshal(raw, &en); err != nil {
		t.Fatal(err)
	}
	translate := func(key string) string {
		var node any = en
		for _, part := range strings.Split(key, ".") {
			m, ok := node.(map[string]any)
			if !ok {
				return key
			}
			node = m[part]
		}
		if s, ok := node.(string); ok {
			return s
		}
		return key
	}
	for _, c := range []struct{ role, file string }{
		{"super_admin", "nav-admin.json"},
		{"viewer", "nav-viewer.json"},
	} {
		nav := BuildNav(NavInput{
			Can:          func(p string) bool { return RoleHasPermission(c.role, p) },
			IsSuperAdmin: IsSuperAdminRole(c.role),
			Role:         c.role,
			T:            translate,
		}).Bootstrap()
		want, err := json.MarshalIndent(nav, "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("..", "..", "..", "web-ui", "tests", "fixtures", c.file)
		if os.Getenv("UPDATE_NAV_FIXTURES") == "1" {
			if err := os.WriteFile(path, append(want, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		have, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(have, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(want, &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s is not the navigation the server sends a %s; run UPDATE_NAV_FIXTURES=1 go test ./console/access -run TestWebNavFixturesAreTheServersNav", c.file, c.role)
		}
	}
}
