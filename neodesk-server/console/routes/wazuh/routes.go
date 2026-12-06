// Package wazuh holds the routes of the connections to Wazuh servers
// (package console/wazuh): the connections, their test, the setup of
// NeoDesk's users on Wazuh, and the roles those users need. Every route
// needs server.config, like the other integrations, and every change
// writes an audit entry. Passwords are answered masked; the mask sent
// back keeps the stored one. An admin login (setup, delete) is used for
// that one request and kept nowhere, not even its user name in the audit
// log.
//
//	GET    /api/integrations/wazuh/connections
//	POST   /api/integrations/wazuh/connections              {scope, org_id, name, enabled, api_url, api_user, api_password, indexer_url, indexer_user, indexer_password, ca_certs, dashboard_url, min_level, request_budget_count, sync}
//	GET    /api/integrations/wazuh/connections/{id}         with the last test's result
//	PATCH  /api/integrations/wazuh/connections/{id}         the fields to change; scope and organization are fixed
//	DELETE /api/integrations/wazuh/connections/{id}         optional {api_user, api_password, indexer_user, indexer_password}: remove the setup's objects from Wazuh first
//	POST   /api/integrations/wazuh/connections/{id}/test    every stage, every missing permission and unreadable index
//	POST   /api/integrations/wazuh/connections/{id}/setup   {api_user, api_password, indexer_user, indexer_password} of a Wazuh admin
//	GET    /api/integrations/wazuh/roles                    the API role and indexer role NeoDesk's users need
//	GET    /api/integrations/wazuh/connections/{id}/pack           the content pack: shipped, installed, waiting; ?live=true reads the files on the manager
//	POST   /api/integrations/wazuh/connections/{id}/pack/install   install or update the pack, stage by stage
//	POST   /api/integrations/wazuh/connections/{id}/pack/restart   {restart_id, confirm: "restart"}: restart the manager for a change that waits for it
//	POST   /api/integrations/wazuh/connections/{id}/pack/uninstall remove the pack's files
//
// The pack's runs answer 200 with their stages also when they fail or
// are refused; the stages hold Wazuh's own words only after a strict
// filter (wazuh_says), and the audit entries never do.
package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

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
	const events = base + "/{id}/events"
	r.Get(events, h.eventTarget, d.RequireAuth, perm)
	r.Patch(events, h.updateEvents, d.RequireAuth, perm)
	r.Post(events+"/test", h.testEvents, d.RequireAuth, perm)
	r.Get(events+"/deliveries", h.eventDeliveries, d.RequireAuth, perm)
	r.Get(events+"/deliveries/{deliveryId}", h.eventDelivery, d.RequireAuth, perm)
	r.Get("/api/integrations/wazuh/roles", h.roles, d.RequireAuth, perm)
	r.Get(base+"/{id}/pack", h.packStatus, d.RequireAuth, perm)
	r.Post(base+"/{id}/pack/install", h.packInstall, d.RequireAuth, perm)
	r.Post(base+"/{id}/pack/restart", h.packRestart, d.RequireAuth, perm)
	r.Post(base+"/{id}/pack/uninstall", h.packUninstall, d.RequireAuth, perm)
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
	type eventStatus struct {
		Enabled      bool                 `json:"enabled"`
		Mode         string               `json:"mode"`
		State        string               `json:"state"`
		Reason       string               `json:"reason"`
		LastLoopback *core.LoopbackResult `json:"last_loopback"`
	}
	type listEntry struct {
		core.View
		Events eventStatus `json:"events"`
	}
	scopes, err := s.OrganizationScopes(r.Context())
	if h.refused(w, r, err) {
		return
	}
	out := make([]listEntry, 0, len(all))
	for _, c := range all {
		target, err := s.EventTargetOf(r.Context(), c)
		if h.refused(w, r, err) {
			return
		}
		out = append(out, listEntry{
			View:   s.ViewOf(r.Context(), c),
			Events: eventStatus{target.Enabled, target.Mode, target.State, target.Reason, target.LastLoopback},
		})
	}
	kit.OK(w, r, map[string]any{"connections": out, "organizations": scopes})
}

// body reads the request's JSON into v; an empty body leaves v as it is.
func (h *handlers) body(w http.ResponseWriter, r *http.Request, v any) bool {
	raw := middleware.BodyValue(r).Raw()
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		kit.Fail(w, r, http.StatusBadRequest, kit.T(r, "api_errors.invalid_integration", kit.Vars("error", "the body is not a JSON object of the fields")))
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
	kit.OK(w, r, s.ViewOf(r.Context(), c))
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
	LastTest *core.TestResult `json:"last_test"`
}

func (h *handlers) get(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var last *core.TestResult
	if json.Unmarshal([]byte(c.LastTest), &last) != nil {
		last = nil
	}
	if last != nil {
		// Older rows were encoded before the test set Stored on its reply.
		last.Stored = true
	}
	kit.OK(w, r, detail{View: s.ViewOf(r.Context(), c), LastTest: last})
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
	kit.OK(w, r, s.ViewOf(r.Context(), after))
}

func (h *handlers) remove(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var admin core.AdminLogin
	if !h.body(w, r, &admin) {
		return
	}
	admin.APIUser, admin.IndexerUser = strings.TrimSpace(admin.APIUser), strings.TrimSpace(admin.IndexerUser)
	_, res, err := s.Delete(r.Context(), c.ID, admin)
	if h.refused(w, r, err) {
		return
	}
	details := core.Label(c)
	if removed := doneNames(res.Steps, "removed"); len(removed) > 0 {
		details += "; removed from Wazuh with an administrator login: " + strings.Join(removed, ", ")
	}
	if len(res.LeftInWazuh) > 0 {
		details += "; left in Wazuh: " + strings.Join(res.LeftInWazuh, ", ")
	}
	if res.Deleted == "" {
		// The connection stays: removing its objects from Wazuh failed
		_ = h.d.LogAction(r, "wazuh_connection_changed", details+"; not deleted: "+res.Error)
	} else {
		_ = h.d.LogAction(r, "wazuh_connection_deleted", details)
	}
	kit.OK(w, r, res)
}

// doneNames lists "target what" of the steps that ended as done.
func doneNames(steps []core.SetupStep, done string) []string {
	var out []string
	for _, st := range steps {
		if st.Done == done {
			out = append(out, st.Target+" "+st.What)
		}
	}
	return out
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
	if !res.Stored {
		outcome += ", not stored: the connection changed meanwhile"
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
	res, err := s.SetUp(r.Context(), c.ID, admin)
	if h.refused(w, r, err) {
		return
	}
	// The entry says what was done and with which kind of login, never
	// whose
	var sides []string
	if strings.TrimSpace(admin.APIUser) != "" {
		sides = append(sides, "the API")
	}
	if strings.TrimSpace(admin.IndexerUser) != "" {
		sides = append(sides, "the indexer")
	}
	outcome := "ok"
	switch {
	case res.Collision:
		outcome = "stopped before any change: " + res.Error
	case !res.OK:
		outcome = "failed: " + res.Error
	}
	details := core.Label(c) + ": with an administrator login for " + strings.Join(sides, " and ") + ": " + outcome
	if done := append(doneNames(res.Steps, "created"), doneNames(res.Steps, "updated")...); len(done) > 0 {
		details += "; made or changed: " + strings.Join(done, ", ")
	}
	_ = h.d.LogAction(r, "wazuh_connection_set_up", details)
	kit.OK(w, r, res)
}

func (h *handlers) roles(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok {
		return
	}
	kit.OK(w, r, s.Roles())
}

// refused answers 400 for settings that aren't valid, 404 for a
// connection that is not there, 409 while a setup works on it or when it
// changed meanwhile, 503 without the key file, and reports whether it
// answered at all.
func (h *handlers) refused(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	if bad, ok := core.IsInvalid(err); ok {
		kit.FailCode(w, r, http.StatusBadRequest, bad.Message, "invalid_"+bad.Field)
		return true
	}
	switch {
	case errors.Is(err, core.ErrNotFound):
		kit.Fail(w, r, http.StatusNotFound, kit.T(r, "api_errors.integration_not_found", nil))
	case errors.Is(err, core.ErrManagerBusy):
		kit.FailCode(w, r, http.StatusConflict, kit.T(r, "api_errors.wazuh_manager_busy", nil), "manager_busy")
	case errors.Is(err, core.ErrBusy):
		kit.FailCode(w, r, http.StatusConflict, kit.T(r, "api_errors.wazuh_setup_running", nil), "busy")
	case errors.Is(err, core.ErrChanged):
		kit.FailCode(w, r, http.StatusConflict, kit.T(r, "api_errors.wazuh_connection_changed_meanwhile", nil), "changed")
	case errors.Is(err, integrations.ErrNoKey):
		kit.Fail(w, r, http.StatusServiceUnavailable, kit.T(r, "api_errors.server_cannot_store_secrets_key_file", nil))
	default:
		h.fail(w, r, err)
	}
	return true
}

func (h *handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	h.log.Error("Wazuh error:", err)
	kit.Fail(w, r, http.StatusInternalServerError, kit.T(r, "errors.server_error", nil))
}

func (h *handlers) packStatus(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	st, err := s.PackStatus(r.Context(), c.ID, r.URL.Query().Get("live") == "true")
	if h.refused(w, r, err) {
		return
	}
	kit.OK(w, r, st)
}

func userName(r *http.Request) string {
	if u := kit.User(r); u != nil {
		return u.Username
	}
	return ""
}

// actor is who started a run, captured from the request before the run:
// the run goes on when its request ends, and so does its audit entry.
type actor struct {
	user, actor int64
	ip          string
}

func actorOf(r *http.Request) actor {
	return actor{user: kit.UserID(r), actor: kit.ActorID(r), ip: kit.ClientIP(r)}
}

// auditAs writes an audit entry for a run with the captured actor, on a
// bounded context of its own, and answers why it failed ("" when written).
// A failure is logged too: the answer may not reach anyone.
func (h *handlers) auditAs(who actor, action, details string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var err error
	if who.actor != who.user {
		err = h.d.Audit.WriteAbout(ctx, who.actor, who.user, action, details, who.ip)
	} else {
		err = h.d.Audit.Write(ctx, who.user, action, details, who.ip)
	}
	if err != nil {
		h.log.Error("Wazuh: the audit entry of a content pack run could not be written:", err)
		return "The audit entry could not be written."
	}
	return ""
}

// runDetails is the audit entry's text for a run: what it did and how it
// ended, in NeoDesk's words, never Wazuh's.
func runDetails(c *core.Connection, run *core.PackRun) string {
	d := core.Label(c) + ": " + run.Operation + " " + run.Result
	if run.Version > 0 {
		d += fmt.Sprintf(", pack version %d, rule ids from %d", run.Version, run.Base)
	}
	if run.RestartNeeded {
		d += ", waits for a confirmed restart (restart id " + run.RestartID + ")"
	}
	if run.Error != "" {
		d += "; " + run.Error
	}
	switch {
	case run.RollbackFailed:
		d += "; undoing the change failed in part, NeoDesk keeps its journal"
	case run.RolledBack:
		d += "; the change is undone"
	}
	if len(run.Conflicts) > 0 {
		d += "; changed by someone else and left alone: " + strings.Join(run.Conflicts, ", ")
	}
	return d + fmt.Sprintf("; %d requests to Wazuh", run.Requests)
}

// installRequest names the SHA-256 of files under the pack's names that
// NeoDesk didn't write and may take over.
type installRequest struct {
	Adopt []string `json:"adopt"`
}

func (h *handlers) packInstall(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var in installRequest
	if !h.body(w, r, &in) {
		return
	}
	who := actorOf(r)
	run, err := s.InstallPack(r.Context(), c.ID, userName(r), in.Adopt)
	if h.refused(w, r, err) {
		return
	}
	switch run.Result {
	case core.PackInstalled, core.PackUnchanged, core.PackPartial:
		run.AuditError = h.auditAs(who, "wazuh_pack_installed", runDetails(c, run))
	case core.PackRestartNeeded:
		run.AuditError = h.auditAs(who, "wazuh_pack_staged", runDetails(c, run))
	default:
		run.AuditError = h.auditAs(who, "wazuh_pack_install_failed", runDetails(c, run))
	}
	kit.OK(w, r, run)
}

func (h *handlers) packUninstall(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	who := actorOf(r)
	run, err := s.UninstallPack(r.Context(), c.ID, userName(r))
	if h.refused(w, r, err) {
		return
	}
	switch run.Result {
	case core.PackRemoved:
		run.AuditError = h.auditAs(who, "wazuh_pack_uninstalled", runDetails(c, run))
	case core.PackRestartNeeded:
		run.AuditError = h.auditAs(who, "wazuh_pack_staged", runDetails(c, run))
	default:
		run.AuditError = h.auditAs(who, "wazuh_pack_uninstall_failed", runDetails(c, run))
	}
	kit.OK(w, r, run)
}

// restartRequest confirms a restart: the change's restart id, and the
// word restart, so no stray request restarts a manager.
type restartRequest struct {
	RestartID string `json:"restart_id"`
	Confirm   string `json:"confirm"`
}

func (h *handlers) packRestart(w http.ResponseWriter, r *http.Request) {
	s, c, ok := h.connection(w, r)
	if !ok {
		return
	}
	var in restartRequest
	if !h.body(w, r, &in) {
		return
	}
	if in.Confirm != "restart" {
		h.refused(w, r, core.ErrNoConfirm)
		return
	}
	op := ""
	if c.Pack.Journal != nil {
		op = c.Pack.Journal.Op
	}
	who := actorOf(r)
	run, err := s.ConfirmRestart(r.Context(), c.ID, strings.TrimSpace(in.RestartID), userName(r))
	if h.refused(w, r, err) {
		return
	}
	// The restart has its own entry, once Wazuh was asked
	var errs []string
	for _, st := range run.Stages {
		if st.ID == core.PackStageRestart && (st.State == core.StateOK || st.Code == 0 && st.State == core.StateFailed) {
			if e := h.auditAs(who, "wazuh_manager_restarted", core.Label(c)+": asked to restart to load the "+op+" of the content pack (restart id "+in.RestartID+")"); e != "" {
				errs = append(errs, e)
			}
			break
		}
	}
	var e string
	switch {
	case run.Result == core.PackInstalled || run.Result == core.PackPartial:
		e = h.auditAs(who, "wazuh_pack_installed", runDetails(c, run))
	case run.Result == core.PackRemoved:
		e = h.auditAs(who, "wazuh_pack_uninstalled", runDetails(c, run))
	case op == core.OpUninstall:
		e = h.auditAs(who, "wazuh_pack_uninstall_failed", runDetails(c, run))
	default:
		e = h.auditAs(who, "wazuh_pack_install_failed", runDetails(c, run))
	}
	if e != "" {
		errs = append(errs, e)
	}
	run.AuditError = strings.Join(errs, " ")
	kit.OK(w, r, run)
}
