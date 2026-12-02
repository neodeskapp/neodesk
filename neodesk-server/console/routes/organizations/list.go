package organizations

import (
	"net/http"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// list answers GET /api/panel/org: the API server's organizations, which
// the console sees all of, held to the ones the signed-in account may
// reach: a server-level role (admin, super admin, server admin, global
// admin) every one, any other account those it is a member of
// (org_users). The rest of the answer goes out as the API
// server gave it.
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	resp, err := h.api.Get(r.Context(), "/org")
	if err != nil {
		status, data := goapipath.FailureOf(err, unreachable)
		goapipath.WriteJSON(w, r, status, data)
		return
	}
	data := resp.Data()
	member, all := h.reach(r)
	if all {
		goapipath.WriteJSON(w, r, resp.Status, data)
		return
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

// reach is which organizations the signed-in account may reach: all for a
// server-level role (admin, super admin, server admin, global admin),
// else those it is a member of.
func (h *handlers) reach(r *http.Request) (member map[string]bool, all bool) {
	user := kit.User(r)
	if user != nil && auth.IsServerLevel(user.Role) {
		return nil, true
	}
	if user != nil && h.store != nil {
		member, _ = devicefields.Memberships(r.Context(), h.store, user.ID, user.Username)
	}
	return member, false
}

// memberOnly holds the routes of one organization to the list's rule: an
// organization the account may not reach answers 404, as one that is not
// there (#529). An id the API server would not be called with goes on,
// so the route answers its 400 as before.
func (h *handlers) memberOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if target, err := orgPath("")(r); err == nil {
			if member, all := h.reach(r); !all && !member[strings.TrimPrefix(target, "/org/")] {
				goapipath.WriteJSON(w, r, http.StatusNotFound, goapipath.ErrorBody{Error: "not found"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
