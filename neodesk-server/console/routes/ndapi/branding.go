package ndapi

import (
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/console/branding"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// What a client may read of the panel without signing in: who it is, as
// the branding was saved last.

type serverInfoAnswer struct {
	OK        bool   `json:"ok"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	PanelName any    `json:"panel_name"`
}

// serverInfo answers GET /api/nd/server-info: the panel's identity, which
// the remote viewer checks a panel address with.
func (h *handlers) serverInfo(w http.ResponseWriter, r *http.Request) {
	b := h.d.Branding.GetBranding()
	kit.JSON(w, r, http.StatusOK, serverInfoAnswer{
		OK: true, Product: "neodesk-panel", Version: h.version,
		PanelName: orValue(member(b, "app_name"), configuredAppName),
	})
}

// member is b[key] of a branding object, nil when it has none.
func member(b *branding.Object, key string) any {
	v, _ := b.Get(key)
	return v
}
