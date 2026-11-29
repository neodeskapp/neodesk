package webui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCodePagesLeaveOutCustomCSS: the pages of quick support and invite
// links (/s/<code>, /join/<code>, also with the no-script block) ask for
// the branding stylesheet without the administrator's own CSS, so it can't
// hide what the page says about where the link comes from. Every other
// page keeps the stylesheet with it.
func TestCodePagesLeaveOutCustomCSS(t *testing.T) {
	const link = `<link rel="stylesheet" href="/css/branding.css" />`
	const without = `<link rel="stylesheet" href="/css/branding.css?custom=0" />`
	for _, base := range []string{"", "/app2"} {
		dir := copySite(t, base)
		index := filepath.Join(dir, "index.html")
		html := strings.Replace(readSite(t, dir, "index.html"), "</head>", link+"</head>", 1)
		if err := os.WriteFile(index, []byte(html), 0o644); err != nil {
			t.Fatal(err)
		}
		touchAll(t, dir, siteTime)
		h := New(Options{Dir: dir, Production: true, Session: sessionFromHeader})
		for _, path := range []string{"/s/ABCD2345", "/join/ABCD2345"} {
			a := serve(h, "GET", base+path, nil)
			if !strings.Contains(a.body, without) || strings.Contains(a.body, link) {
				t.Errorf("%s%s: %d, custom CSS still asked for: %q", base, path, a.status, clip(a.body))
			}
		}
		a := record(func(w http.ResponseWriter) {
			h.PageWith(w, rawRequest("GET", base+"/join/ABCD2345", nil), "<noscript>x</noscript>")
		})
		if !strings.Contains(a.body, without) || strings.Contains(a.body, link) {
			t.Errorf("%s/join/ with its no-script block asks for custom CSS: %q", base, clip(a.body))
		}
		for path, who := range map[string]map[string]string{"/login": nil, "/d/abc": nil, "/set-password": nil, "/devices": admin} {
			if a := serve(h, "GET", base+path, who); !strings.Contains(a.body, link) {
				t.Errorf("%s%s lost the custom CSS: %d %q", base, path, a.status, clip(a.body))
			}
		}
	}
}
