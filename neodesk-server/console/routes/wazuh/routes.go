// Package wazuh holds the routes of the connections to Wazuh servers
// (package console/wazuh): the connections, their test, the setup of
// NeoDesk's users on Wazuh, and the roles those users need. Every route
// needs server.config, like the other integrations, and every change
// writes an audit entry. Passwords are answered masked; the mask sent
// back keeps the stored one. The setup's admin login is used for the one
// request and kept nowhere.
//
//	GET    /api/integrations/wazuh/connections
//	POST   /api/integrations/wazuh/connections              {scope, org_id, name, enabled, api_url, api_user, api_password, indexer_url, indexer_user, indexer_password, ca_certs, dashboard_url, min_level, request_budget_count, sync}
//	GET    /api/integrations/wazuh/connections/{id}         with the last test's result
//	PATCH  /api/integrations/wazuh/connections/{id}         the fields to change
//	DELETE /api/integrations/wazuh/connections/{id}
//	POST   /api/integrations/wazuh/connections/{id}/test    every stage, every missing permission and unreadable index
//	POST   /api/integrations/wazuh/connections/{id}/setup   {api_user, api_password, indexer_user, indexer_password} of a Wazuh admin
//	GET    /api/integrations/wazuh/roles                    the API role and indexer role NeoDesk's users need
package wazuh

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/middleware"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// Permission is what every route needs.
const Permission = "server.config"

type handlers struct {
	d   *kit.Deps
	log *kit.Logger
}

// Register adds the routes.
func Register(d *kit.Deps) {
	h := &handlers{d: d, log: d.Log.Child("WAZUH")}
	r := d.Router
	perm := d.RequirePermission(Permission)
	const base = "/api/integrations/wazuh/connections"
	r.Get(base, h.list, d.RequireAuth, perm)
	r.Post(base, h.create, d.RequireAuth, perm)
	r.Get(base+"/{id}", h.get, d.RequireAuth, perm)
	r.Patch(base+"/{id}", h.update, d.RequireAuth, perm)
	r.Delete(base+"/{id}", h.remove, d.RequireAuth, perm)
	r.Post(base+"/{id}/test", h.test, d.RequireAuth, perm)
	r.Post(base+"/{id}/setup", h.setup, d.RequireAuth, perm)
	r.Get("/api/integrations/wazuh/roles", h.roles, d.RequireAuth, perm)
}

func (h *handlers) svc(w http.ResponseWriter, r *http.Request) (*core.Service, bool) {
	if h.d.Wazuh == nil {
		kit.Fail(w, r, http.StatusServiceUnavailable, kit.T(r, "api_errors.integrations_not_available_server", nil))
		return nil, false
	}
	return h.d.Wazuh, true
}

func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok {
		return
	}
	all, err := s.Connections(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := make([]core.View, 0, len(all))
	for _, c := range all {
		out = append(out, core.ViewOf(c))
	}
	kit.OK(w, r, map[string]any{"connections": out})
}

// body reads the request's JSON into v.
func (h *handlers) body(w http.ResponseWriter, r *http.Request, v any) bool {
	raw := middleware.BodyValue(r).Raw()
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		kit.Fail(w, r, http.StatusBadRequest, kit.T(r, "api_errors.invalid_integration", kit.Vars("error", err.Error())))
		return false
	}
	return true
}

func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok {
		return
	}
	var in core.Input
	if !h.body(w, r, &in) {
		return
	}
	by := ""
	if u := kit.User(r); u != nil {
		by = u.Username
	}
	c, err := s.Create(r.Context(), in, by)
	if h.refused(w, r, err) {
		return
	}
	_ = h.d.LogAction(r, "wazuh_connection_created", core.Label(c))
	kit.OK(w, r, core.ViewOf(c))
}

func (h *handlers) connection(w http.ResponseWriter, r *http.Request) (*core.Service, *core.Connection, bool) {
	s, ok := h.svc(w, r)
	if !ok {
		return nil, nil, false
	}
	c, err := s.Connection(r.Context(), r.PathValue("id"))
	if h.refused(w, r, err) {
		return nil, nil, false
	}
	return s, c, true
}

// detail is a connection with the result of its last test, null before
// the first.
type detail struct {
	core.View
	LastTest json.RawMessage `json:"last_test"`
}

func (h *handlers) get(w http.ResponseWriter, r *http.Request) {
	_, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	last := json.RawMessage("null")
	if c.LastTest != "" && json.Valid([]byte(c.LastTest)) {
		last = json.RawMessage(c.LastTest)
	}
	kit.OK(w, r, detail{View: core.ViewOf(c), LastTest: last})
}

func (h *handlers) update(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var in core.Input
	if !h.body(w, r, &in) {
		return
	}
	after, changes, err := s.Update(r.Context(), c.ID, in)
	if h.refused(w, r, err) {
		return
	}
	if len(changes) > 0 {
		_ = h.d.LogAction(r, "wazuh_connection_changed", core.Label(after)+": "+strings.Join(changes, ", "))
	}
	kit.OK(w, r, core.ViewOf(after))
}

func (h *handlers) remove(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	if _, err := s.Delete(r.Context(), c.ID); h.refused(w, r, err) {
		return
	}
	_ = h.d.LogAction(r, "wazuh_connection_deleted", core.Label(c))
	kit.OK(w, r, map[string]any{"deleted": c.ID})
}

func (h *handlers) test(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	res, err := s.Test(r.Context(), c.ID)
	if h.refused(w, r, err) {
		return
	}
	outcome := "ok"
	if !res.OK {
		outcome = "failed"
	}
	if res.Version != "" {
		outcome += ", Wazuh " + res.Version
	}
	_ = h.d.LogAction(r, "wazuh_connection_tested", core.Label(c)+": "+outcome)
	kit.OK(w, r, res)
}

func (h *handlers) setup(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var admin core.AdminLogin
	if !h.body(w, r, &admin) {
		return
	}
	res, _, err := s.SetUp(r.Context(), c.ID, admin)
	if h.refused(w, r, err) {
		return
	}
	// The entry names who signed in and what was done, never a password
	var parts []string
	if admin.APIUser != "" {
		parts = append(parts, "API as "+strings.TrimSpace(admin.APIUser))
	}
	if admin.IndexerUser != "" {
		parts = append(parts, "indexer as "+strings.TrimSpace(admin.IndexerUser))
	}
	outcome := "ok"
	if !res.OK {
		outcome = "failed"
	}
	_ = h.d.LogAction(r, "wazuh_connection_set_up", core.Label(c)+": "+strings.Join(parts, ", ")+": "+outcome)
	kit.OK(w, r, res)
}

func (h *handlers) roles(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.svc(w, r); !ok {
		return
	}
	kit.OK(w, r, core.V4Roles())
}

// refused answers 400 for settings that aren't valid, 404 for a
// connection that is not there, 503 without the key file, and reports
// whether it answered at all.
func (h *handlers) refused(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	if bad, ok := core.IsInvalid(err); ok {
		kit.FailCode(w, r, http.StatusBadRequest, bad.Message, "invalid_"+bad.Field)
		return true
	}
	if errors.Is(err, core.ErrNotFound) {
		kit.Fail(w, r, http.StatusNotFound, kit.T(r, "api_errors.integration_not_found", nil))
		return true
	}
	if errors.Is(err, integrations.ErrNoKey) {
		kit.Fail(w, r, http.StatusServiceUnavailable, kit.T(r, "api_errors.server_cannot_store_secrets_key_file", nil))
		return true
	}
	h.fail(w, r, err)
	return true
}

func (h *handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	h.log.Error("Wazuh error:", err)
	kit.Fail(w, r, http.StatusInternalServerError, kit.T(r, "errors.server_error", nil))
}
