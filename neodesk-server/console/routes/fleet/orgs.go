package fleet

import (
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// The API server holds the resource routes to the caller's organizations
// (requireOrgMembership), but the console calls it as itself, which
// passes for every organization. So the console holds the signed-in
// account to its organizations here, as the API server would: an admin
// or global admin reaches every organization, any other account the
// ones it is a member of (org_users).

const notMember = "Not a member of this organization"

// memberOf lets a route of one organization's resources on for an
// account that may reach the organization, and answers 403 otherwise. A
// path the API server would not be called with (pattern's parameters are
// checked first) goes on, so the route answers its 400 as before.
func (h *handlers) memberOf(pattern string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := kit.User(r)
		if user == nil {
			fail(w, r, http.StatusForbidden, notMember)
			return
		}
		if auth.IsSuperAdminRole(user.Role) || user.Role == auth.RoleGlobalAdmin {
			next(w, r)
			return
		}
		if _, err := goapipath.PathOf(r, pattern)(); err != nil {
			next(w, r)
			return
		}
		var orgs map[string]bool
		if h.d != nil && h.d.Store != nil {
			orgs, _ = devicefields.Memberships(r.Context(), h.d.Store, user.ID, user.Username)
		}
		if !orgs[r.PathValue("orgId")] {
			fail(w, r, http.StatusForbidden, notMember)
			return
		}
		next(w, r)
	}
}
