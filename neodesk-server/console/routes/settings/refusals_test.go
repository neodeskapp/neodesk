package settings_test

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/config"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The appearance routes refuse in the caller's language (BUGS L419): a
// theme file that is none, a font or picture of the wrong type, a profile
// without a name. A console without the texts answers the fixed English
// refusals as before.
func TestAppearanceRefusalsInTheCallersLanguage(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		scratch := t.TempDir()
		w := routetest.New(t, routetest.Options{DB: db, Config: func(cfg *config.Config) {
			cfg.LangDir = filepath.Join("..", "..", "static", "files", "lang")
			cfg.FontsDir = filepath.Join(scratch, "fonts")
			cfg.TempDir = filepath.Join(scratch, "tmp")
		}})
		admin := w.As("admin")
		font := part{field: "font", name: "x.png", contentType: "image/png", content: pngBytes}
		logo := part{field: "logo", name: "page.png", contentType: "text/html", content: pngBytes}
		for _, lang := range []struct{ query, theme, profile, fontType, imageType string }{
			{"", `{"success":false,"error":"This is not an appearance file of the console."}`, `{"success":false,"error":"Enter a name for the appearance."}`,
				`{"success":false,"error":"This is not a font file. Upload a .woff2 or .ttf file."}`,
				`{"success":false,"error":"Pick a file of one of these types: PNG, JPEG, GIF, WebP, SVG."}`},
			{"?lang=de", `{"success":false,"error":"Das ist keine Darstellungsdatei der Konsole."}`, `{"success":false,"error":"Gib einen Namen für die Darstellung ein."}`,
				`{"success":false,"error":"Das ist keine Schriftdatei. Lade eine .woff2- oder .ttf-Datei hoch."}`,
				`{"success":false,"error":"Wähle eine Datei in einem dieser Formate: PNG, JPEG, GIF, WebP, SVG."}`},
		} {
			if res := admin.Do("POST", "/api/settings/branding/import"+lang.query, `{"type":"other"}`); res.Status != http.StatusBadRequest || res.Body != lang.theme {
				t.Errorf("import %q: %d %s", lang.query, res.Status, res.Body)
			}
			if res := admin.Do("POST", "/api/settings/branding/profiles"+lang.query, `{"name":" "}`); res.Status != http.StatusBadRequest || res.Body != lang.profile {
				t.Errorf("profile %q: %d %s", lang.query, res.Status, res.Body)
			}
			if res := upload(t, admin, "/api/settings/fonts/upload"+lang.query, font); res.Body != lang.fontType {
				t.Errorf("font %q: %d %s", lang.query, res.Status, res.Body)
			}
			if res := upload(t, admin, "/api/settings/branding/upload-logo"+lang.query, logo); res.Body != lang.imageType {
				t.Errorf("logo %q: %d %s", lang.query, res.Status, res.Body)
			}
		}
	})
}

// A save with no branding mode and an upload for a setting that takes no
// picture are refused in the caller's language too.
func TestBrandingRefusalsInTheCallersLanguage(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		scratch := t.TempDir()
		w := routetest.New(t, routetest.Options{DB: db, Config: func(cfg *config.Config) {
			cfg.LangDir = filepath.Join("..", "..", "static", "files", "lang")
			cfg.TempDir = filepath.Join(scratch, "tmp")
		}})
		admin := w.As("admin")
		logo := part{field: "logo", name: "x.png", contentType: "image/png", content: pngBytes}
		for _, lang := range []struct{ query, mode, target string }{
			{"", `{"success":false,"error":"Choose NeoDesk or \"Your own branding\" as the branding mode."}`,
				`{"success":false,"error":"Pictures can't be uploaded for this setting."}`},
			{"lang=de", `{"success":false,"error":"Wähle als Branding-Modus NeoDesk oder „Eigenes Branding“."}`,
				`{"success":false,"error":"Für diese Einstellung lassen sich keine Bilder hochladen."}`},
			{"lang=fr", `{"success":false,"error":"Choisissez NeoDesk ou « Votre propre marque » comme mode de marque."}`,
				`{"success":false,"error":"Impossible d'envoyer une image pour ce paramètre."}`},
		} {
			if res := admin.Do("POST", "/api/settings/branding?"+lang.query, `{"brandingMode":"branded"}`); res.Status != http.StatusBadRequest || res.Body != lang.mode {
				t.Errorf("mode %q: %d %s", lang.query, res.Status, res.Body)
			}
			if res := upload(t, admin, "/api/settings/branding/upload-logo?for=bgImageUrl&"+lang.query, logo); res.Status != http.StatusBadRequest || res.Body != lang.target {
				t.Errorf("target %q: %d %s", lang.query, res.Status, res.Body)
			}
		}
	})
}

// A picture of a type its setting does not take is refused with the types
// that setting takes: the square icon refuses a JPEG naming PNG and SVG,
// the logo's refusal names SVG, which it takes, and a background's names
// every type a background takes.
func TestPictureRefusalsNameTheTypesOfTheirSetting(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		scratch := t.TempDir()
		w := routetest.New(t, routetest.Options{DB: db, Config: func(cfg *config.Config) {
			cfg.LangDir = filepath.Join("..", "..", "static", "files", "lang")
			cfg.TempDir = filepath.Join(scratch, "tmp")
		}})
		admin := w.As("admin")
		jpeg := part{field: "logo", name: "photo.jpg", contentType: "image/jpeg", content: pngBytes}
		webp := part{field: "logo", name: "photo.webp", contentType: "image/webp", content: pngBytes}
		page := part{field: "logo", name: "page.png", contentType: "text/html", content: pngBytes}
		bmp := part{field: "background", name: "a.bmp", contentType: "image/bmp", content: pngBytes}
		for _, c := range []struct {
			path string
			file part
			want string
		}{
			{"/api/settings/branding/upload-logo?for=iconUrl", jpeg, "Pick a file of one of these types: PNG, SVG."},
			{"/api/settings/branding/upload-logo?for=mailLogoUrl", webp, "Pick a file of one of these types: PNG, JPEG, GIF."},
			{"/api/settings/branding/upload-logo?for=logoDarkUrl", page, "Pick a file of one of these types: PNG, JPEG, GIF, WebP, SVG."},
			{"/api/settings/branding/upload-background", bmp, "Pick a file of one of these types: PNG, JPEG, GIF, WebP, SVG."},
			// The language of the query stays for the requests after it
			{"/api/settings/branding/upload-logo?for=iconUrl&lang=de", jpeg, "Wähle eine Datei in einem dieser Formate: PNG, SVG."},
		} {
			res := upload(t, admin, c.path, c.file)
			if res.Status != http.StatusBadRequest || decode(t, res.Body)["error"] != c.want {
				t.Errorf("%s %s: %d %s, want the error %q", c.path, c.file.contentType, res.Status, res.Body, c.want)
			}
		}
	})
}
