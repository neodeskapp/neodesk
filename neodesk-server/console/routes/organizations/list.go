package organizations

import (
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// list answers GET /api/panel/org: the API server's organizations, which
// the console sees all of, held to the ones the signed-in account may
// reach, by the API server's own rule (requireOrgMembership): an admin,
// super admin or global admin every one, any other account those it is
// a member of (org_users). The rest of the answer goes out as the API
// server gave it.
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	resp, err := h.api.Get(r.Context(), "/org")
	if err != nil {
		status, data := goapipath.FailureOf(err, unreachable)
		goapipath.WriteJSON(w, r, status, data)
		return
	}
	data := resp.Data()
	user := kit.User(r)
	if user != nil && (auth.IsSuperAdminRole(user.Role) || user.Role == auth.RoleGlobalAdmin) {
		goapipath.WriteJSON(w, r, resp.Status, data)
		return
	}
	var member map[string]bool
	if user != nil && h.store != nil {
		member, _ = devicefields.Memberships(r.Context(), h.store, user.ID, user.Username)
	}
	if obj, ok := data.(*goapi.Object); ok {
		if list, ok := obj.Get("organizations").([]any); ok {
			kept := make([]any, 0, len(list))
			for _, entry := range list {
				if org, ok := entry.(*goapi.Object); ok && member[org.Str("id")] {
					kept = append(kept, org)
				}
			}
			obj = obj.Clone()
			obj.Set("organizations", kept)
			data = obj
		}
	}
	goapipath.WriteJSON(w, r, resp.Status, data)
}
