package wazuh

import (
	"net/http"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

func registerState(d *kit.Deps, h *handlers) {
	r := d.Router
	perm := d.RequirePermission(SecurityViewPermission)
	const base = "/api/devices/{id}/wazuh"
	r.Get(base+"/vulnerabilities", h.deviceStateList(core.ListVulnerabilities), d.RequireAuth, perm)
	r.Get(base+"/sca/{policy}/checks", h.deviceStateList(core.ListSCAChecks), d.RequireAuth, perm)
	r.Get(base+"/inventory/{kind}", h.deviceStateList(""), d.RequireAuth, perm)
	r.Get("/api/integrations/wazuh/most-vulnerable", h.mostVulnerable, d.RequireAuth, perm)
}

func (h *handlers) stateDeviceAllowed(w http.ResponseWriter, r *http.Request) bool {
	ctx, id := r.Context(), r.PathValue("id")
	dev := h.d.Backend.GetDeviceByID(ctx, id, false)
	if dev == nil {
		kit.Fail(w, r, http.StatusNotFound, kit.T(r, "devices.not_found", nil))
		return false
	}
	allowed, err := h.d.DeviceGroups.UserCanAccessDevice(ctx, kit.User(r), dev)
	if err != nil {
		h.fail(w, r, err)
		return false
	}
	if !allowed {
		kit.Fail(w, r, http.StatusForbidden, kit.T(r, "errors.forbidden", nil))
	}
	return allowed
}

func (h *handlers) deviceStateList(listKind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.svc(w, r)
		if !ok || !h.stateDeviceAllowed(w, r) {
			return
		}
		q := r.URL.Query()
		kind := listKind
		if kind == "" {
			kind = r.PathValue("kind")
			if kind == core.ListVulnerabilities || kind == core.ListSCAChecks {
				h.badQuery(w, r, "kind")
				return
			}
		}
		limit, ok := queryInt(r, "limit", 25, 1, core.StateListLimit)
		if !ok {
			h.badQuery(w, r, "limit")
			return
		}
		offset, ok := queryInt(r, "offset", 0, 0, core.StateListWindow-limit)
		if !ok {
			h.badQuery(w, r, "offset")
			return
		}
		connID := q.Get("connection_id")
		if len(connID) > 64 || (connID != "" && !core.DeviceIDPattern.MatchString(connID)) {
			h.badQuery(w, r, "connection_id")
			return
		}
		req := core.StateListQuery{Kind: kind, Policy: r.PathValue("policy"), Severity: q.Get("severity"), Result: q.Get("result"), Text: strings.TrimSpace(q.Get("search")), Offset: offset, Limit: limit}
		if field := req.InvalidField(); field != "" {
			h.badQuery(w, r, field)
			return
		}
		page, err := s.DeviceStateList(r.Context(), r.PathValue("id"), connID, req)
		if !h.stateDeviceAllowed(w, r) {
			return
		}
		if h.refused(w, r, err) {
			return
		}
		kit.OK(w, r, page)
	}
}

func (h *handlers) mostVulnerable(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok {
		return
	}
	limit, ok := queryInt(r, "limit", 10, 1, 50)
	if !ok {
		h.badQuery(w, r, "limit")
		return
	}
	ctx := r.Context()
	scope, err := h.d.DeviceGroups.LimitedScope(ctx, kit.User(r), func() []*goapi.Object {
		return h.d.Backend.GetAllDevices(ctx, goapi.DeviceFilters{})
	})
	if h.refused(w, r, err) {
		return
	}
	devices, err := s.MostVulnerable(ctx, limit, scope.Has)
	if h.refused(w, r, err) {
		return
	}
	kit.OK(w, r, map[string]any{"devices": devices})
}
