package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/config"
)

// The update files of an imported Companion release are on the client API
// port, and under /client-api on the console's port, in proxy mode, where
// the port hands everything else to the server's API.
func TestUpdateFilesOnTheClientAPIPort(t *testing.T) {
	w := newWorld(t, setup{
		listener: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(599) }),
		configure: func(cfg *config.Config) {
			cfg.APIEnabled, cfg.ClientAPIProxy, cfg.APIHost = true, true, "127.0.0.1:1"
		},
	})
	dir := filepath.Join(w.s.Deps().CompanionUpdates.Releases().Root(), "companion-v0.0.15")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"manifest.json": "{}", "signed-manifest.json": `{"assets":[]}`, "manifest.sig": "sig"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		handler http.Handler
		path    string
	}{
		{w.s.ClientAPI().Handler(), "/api/companion-update/generic/companion-v0.0.15/manifest.sig"},
		{w.s, ClientAPIPath + "/api/companion-update/generic/companion-v0.0.15/manifest.sig"},
	} {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		req.RemoteAddr = "203.0.113.7:40000"
		rec := httptest.NewRecorder()
		c.handler.ServeHTTP(rec, req)
		body, _ := io.ReadAll(rec.Body)
		if rec.Code != 200 || string(body) != "sig" {
			t.Errorf("%s: %d %q", c.path, rec.Code, body)
		}
	}
}
