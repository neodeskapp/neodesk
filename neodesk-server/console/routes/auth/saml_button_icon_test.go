package auth_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// The SAML button takes an icon as OIDC's does: saved with the SAML
// settings, kept by a save that does not name it, refused when it is no
// image, shown in the sign-in page's status only while one is set, and
// left out of the audit entry.
func TestSAMLButtonIcon(t *testing.T) {
	eachWorld(t, setup{}, func(t *testing.T, w *world) {
		samlWorld(t, w, true)
		w.addUser(user{name: "root", role: "super_admin"})
		root := w.agent()
		root.signIn("root")
		put := func(body string) answer {
			t.Helper()
			return root.do("PUT", "/api/settings/saml", body, "Content-Type", "application/json", "X-CSRF-Token", root.csrf())
		}

		if res := w.agent().get("/api/auth/saml/status"); strings.Contains(res.body, "button_icon") {
			t.Errorf("status without an icon: %s", res.body)
		}

		svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="8"/></svg>`
		encoded := base64.StdEncoding.EncodeToString([]byte(svg))
		icon := "data:image/svg+xml;base64," + encoded
		// Declared as WebP: the bytes decide the type
		if res := put(`{"button_icon":"data:image/webp;base64,` + encoded + `"}`); res.status != http.StatusOK {
			t.Fatalf("save the icon: %d %s", res.status, res.body)
		}
		if got := w.text(`SELECT value FROM server_config WHERE key = 'saml.button_icon'`); got != icon {
			t.Fatalf("stored %.60q", got)
		}
		if res := w.agent().get("/api/auth/saml/status"); !strings.Contains(res.body, `"display_name":"Test IdP","button_icon":"`+icon+`"`) {
			t.Errorf("status with an icon: %.300s", res.body)
		}
		if res := root.get("/api/settings/saml"); !strings.Contains(res.body, `"button_icon":"`+icon+`"`) {
			t.Errorf("settings: %.300s", res.body)
		}

		if res := put(`{"display_name":"Other IdP"}`); res.status != http.StatusOK {
			t.Fatalf("save the name: %d %s", res.status, res.body)
		}
		if got := w.text(`SELECT value FROM server_config WHERE key = 'saml.button_icon'`); got != icon {
			t.Errorf("a save without the icon changed it: %.60q", got)
		}

		html := base64.StdEncoding.EncodeToString([]byte(`<html><script>alert(1)</script></html>`))
		if res := put(`{"button_icon":"data:image/svg+xml;base64,` + html + `"}`); res.status != http.StatusBadRequest || !strings.Contains(res.body, `"field":"button_icon"`) {
			t.Errorf("HTML as icon: %d %s", res.status, res.body)
		}
		if res := put(`{"button_icon":42}`); res.status != http.StatusBadRequest {
			t.Errorf("a number as icon: %d %s", res.status, res.body)
		}
		if got := w.text(`SELECT value FROM server_config WHERE key = 'saml.button_icon'`); got != icon {
			t.Errorf("a refused save changed the icon: %.60q", got)
		}

		if res := put(`{"button_icon":""}`); res.status != http.StatusOK {
			t.Fatalf("remove: %d %s", res.status, res.body)
		}
		if res := w.agent().get("/api/auth/saml/status"); strings.Contains(res.body, "button_icon") {
			t.Errorf("status after removal: %s", res.body)
		}

		for _, row := range w.audit() {
			if strings.Contains(row, "base64") || strings.Contains(row, "svg") {
				t.Errorf("the audit entry carries the image: %.200s", row)
			}
		}
	})
}
