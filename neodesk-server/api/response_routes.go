package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// The routes of the response actions (docs/device-response.md):
//
//	GET  /api/peers/{id}/response  what the device can do, its state and
//	                               its recent actions (device.view)
//	POST /api/peers/{id}/response  take one action: device.respond, or
//	                               device.isolate for isolate and release

// responseRouteActions are the actions the POST route takes, by their
// name in the body.
var responseRouteActions = map[string]string{
	"end_sessions": db.ResponseEndSessions, "lock_screen": db.ResponseLockScreen, "message": db.ResponseMessage,
	"block_sessions": db.ResponseBlockSessions, "allow_sessions": db.ResponseAllowSessions,
	"isolate": db.ResponseIsolate, "release": db.ResponseRelease,
}

// ResponseGuard names the hosts no device may be isolated as without an
// explicit override: the console's Wazuh service gives its managers.
type ResponseGuard interface {
	// ProtectedHosts are host names or addresses, each with its reason
	// ("wazuh_manager")
	ProtectedHosts(ctx context.Context) map[string]string
}

type responseGuardHolder struct{ g ResponseGuard }

// SetResponseGuard names who knows the Wazuh managers; nil for none.
func (s *Server) SetResponseGuard(g ResponseGuard) {
	if g == nil {
		s.response.guard.Store(nil)
		return
	}
	s.response.guard.Store(&responseGuardHolder{g: g})
}

func (s *Server) responseGuard() ResponseGuard {
	if h := s.response.guard.Load(); h != nil {
		return h.g
	}
	return nil
}

// protectedReasons says why isolating the device would cut off NeoDesk or
// Wazuh itself: "neodesk_server" when it is this server's host,
// "wazuh_manager" when it is a connected Wazuh manager's host.
func (s *Server) protectedReasons(ctx context.Context, peer *db.Peer) []string {
	var reasons []string
	ip := peerAddress(peer.IP)
	if host, err := os.Hostname(); err == nil && sameHostName(host, peer.Hostname) {
		reasons = append(reasons, "neodesk_server")
	} else if ip != nil && (ip.IsLoopback() || localAddress(ip)) {
		reasons = append(reasons, "neodesk_server")
	}
	if g := s.responseGuard(); g != nil {
		resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		for host, reason := range g.ProtectedHosts(resolveCtx) {
			if slices.Contains(reasons, reason) {
				continue
			}
			if sameHostName(host, peer.Hostname) {
				reasons = append(reasons, reason)
				continue
			}
			if ip == nil {
				continue
			}
			addrs, err := net.DefaultResolver.LookupIP(resolveCtx, "ip", host)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if a.Equal(ip) {
					reasons = append(reasons, reason)
					break
				}
			}
		}
	}
	slices.Sort(reasons)
	return reasons
}

// peerAddress is the address of a device's last contact, without a port.
func peerAddress(v string) net.IP {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	return net.ParseIP(strings.Trim(v, "[]"))
}

// localAddress reports whether ip is an address of this host.
func localAddress(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// sameHostName compares two host names by their first label, without
// case; an address or an empty name matches nothing.
func sameHostName(a, b string) bool {
	first := func(h string) string {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || net.ParseIP(h) != nil {
			return ""
		}
		label, _, _ := strings.Cut(h, ".")
		return label
	}
	fa, fb := first(a), first(b)
	return fa != "" && fa == fb
}

// responseCapabilities says what the device can do, for the console.
func (s *Server) responseCapabilities(deviceID string) map[string]any {
	caps := s.verifiedIdentity(deviceID).Capabilities
	has := func(c string) bool { return slices.Contains(caps, c) }
	endSessions, block := "legacy", "server_only"
	if has(CapResponseEndSessions) {
		endSessions = "typed"
	}
	if has(CapResponseBlockSessions) {
		block = "device"
	}
	return map[string]any{"end_sessions": endSessions, "lock_screen": has(CapResponseLockScreen),
		"message": has(CapResponseMessage), "block_sessions": block, "isolate": has(CapResponseIsolate),
		"nudge": has(CapHeartbeatNudge)}
}

// isolationView is how the console shows an isolation: "isolated" once
// the device confirmed it, "pending" before, "may_have_rolled_back" when
// the device never confirmed it and hasn't been heard of for the roll-back
// window, "none" without one.
func isolationView(st *db.ResponseState, now time.Time) string {
	if st == nil || !st.Isolated {
		return "none"
	}
	var rep responseReport
	_ = json.Unmarshal([]byte(st.Report), &rep)
	if rep.Revision >= st.Revision && rep.Isolated {
		return "isolated"
	}
	since, err := time.Parse(time.RFC3339Nano, st.IsolatedSince)
	heard, herr := time.Parse(time.RFC3339Nano, st.ReportAt)
	if herr != nil || heard.Before(since) {
		heard = since
	}
	if err == nil && now.Sub(heard) > ResponseRollbackWindow {
		return "may_have_rolled_back"
	}
	return "pending"
}

// responseActionView is one action as the routes answer it.
func responseActionView(a *db.ResponseAction) map[string]any {
	result := json.RawMessage(a.Result)
	if !json.Valid(result) {
		result = json.RawMessage(`{}`)
	}
	return map[string]any{"action_id": a.ActionID, "action": a.Kind, "status": a.Status, "code": a.Code,
		"message": a.Message, "result": result, "revision": a.Revision, "requested_by": a.CreatedBy,
		"requested_at": a.CreatedAt, "expires_at": a.ExpiresAt, "shown_at": a.ShownAt, "finished_at": a.FinishedAt,
		"override": a.Override}
}

// handleGetPeerResponse answers what the device can do, its state, what
// an isolation leaves open, and its recent actions.
func (s *Server) handleGetPeerResponse(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.deviceInScope(w, r, id) {
		return
	}
	peer, err := s.db.GetPeer(id)
	if err != nil || peer == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device_not_found"})
		return
	}
	store := s.db.Response()
	st, err := store.GetResponseState(id)
	if err != nil {
		writeInternalError(w, err, "GetResponseState")
		return
	}
	actions, err := store.ListResponseActions(id, 20)
	if err != nil {
		writeInternalError(w, err, "ListResponseActions")
		return
	}
	state := map[string]any{"revision": int64(0), "blocked": false, "blocked_since": "", "blocked_by": "",
		"isolated": false, "isolated_since": "", "isolated_until": "", "isolated_by": "",
		"isolation": isolationView(st, time.Now()), "report": nil, "report_at": ""}
	if st != nil {
		state["revision"], state["blocked"], state["blocked_since"], state["blocked_by"] = st.Revision, st.Blocked, st.BlockedSince, st.BlockedBy
		state["isolated"], state["isolated_since"], state["isolated_until"], state["isolated_by"] = st.Isolated, st.IsolatedSince, st.IsolatedUntil, st.IsolatedBy
		if json.Valid([]byte(st.Report)) && st.Report != "" {
			state["report"] = json.RawMessage(st.Report)
		}
		state["report_at"] = st.ReportAt
	}
	list := make([]map[string]any, 0, len(actions))
	for _, a := range actions {
		list = append(list, responseActionView(a))
	}
	// What an isolation leaves open, for the confirmation: the list the
	// device would get, as this request reached the server
	allow, _, err := s.responseAllowList(id)
	if allow == nil || err != nil {
		allow = []allowEntry{}
	}
	protected := s.protectedReasons(r.Context(), peer)
	if protected == nil {
		protected = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id, "capabilities": s.responseCapabilities(id),
		"state": state, "allow": allow, "protected": protected, "actions": list,
		"rollback_minutes": int(ResponseRollbackWindow / time.Minute)})
}

// handlePostPeerResponse takes one action on the device.
func (s *Server) handlePostPeerResponse(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.deviceInScope(w, r, id) {
		return
	}
	var body struct {
		Action          string `json:"action"`
		Title           string `json:"title"`
		Text            string `json:"text"`
		WaitSeconds     int    `json:"wait_seconds"`
		DurationMinutes int    `json:"duration_minutes"`
		Override        bool   `json:"override_protected"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_body"})
		return
	}
	kind, ok := responseRouteActions[body.Action]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_action"})
		return
	}
	perm := auth.PermDeviceRespond
	if kind == db.ResponseIsolate || kind == db.ResponseRelease {
		perm = auth.PermDeviceIsolate
	}
	if !s.permitted(w, r, perm) {
		return
	}
	peer, err := s.db.GetPeer(id)
	if err != nil || peer == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device_not_found"})
		return
	}
	req := ResponseRequest{DeviceID: id, Kind: kind, By: s.eventActor(r), Title: body.Title, Text: body.Text,
		WaitSeconds: body.WaitSeconds, Override: body.Override && kind == db.ResponseIsolate}
	if body.DurationMinutes != 0 {
		if kind != db.ResponseIsolate || body.DurationMinutes < 5 || body.DurationMinutes > 30*24*60 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_duration", "field": "duration_minutes"})
			return
		}
		req.Until = time.Now().Add(time.Duration(body.DurationMinutes) * time.Minute)
	}
	// NeoDesk's own host and a Wazuh manager's are isolated only on purpose
	if kind == db.ResponseIsolate {
		if reasons := s.protectedReasons(r.Context(), peer); len(reasons) > 0 && !body.Override {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "protected_host", "reasons": reasons})
			return
		}
	}
	action, err := s.IssueResponse(req)
	var capErr *ResponseCapabilityError
	var invalid *ResponseInvalidError
	switch {
	case errors.As(err, &capErr):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "capability_missing", "capability": capErr.Capability})
		return
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_" + invalid.Field, "field": invalid.Field})
		return
	case errors.Is(err, ErrResponseNoChange):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no_change"})
		return
	case errors.Is(err, ErrResponseNoKey):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "device_key_missing"})
		return
	case errors.Is(err, ErrResponseDevice):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device_not_found"})
		return
	case err != nil:
		writeInternalError(w, err, "IssueResponse")
		return
	}
	fields := []string{"action=" + kind, "action_id=" + action.ActionID, "status=" + action.Status}
	if action.Revision > 0 {
		fields = append(fields, "revision="+strconv.FormatInt(action.Revision, 10))
	}
	if !req.Until.IsZero() {
		fields = append(fields, "until="+req.Until.UTC().Format(time.RFC3339))
	}
	if action.Override {
		fields = append(fields, "override_protected=true")
	}
	s.responseAudit(ResponseAuditEvent{Actor: actorFromCtx(r), DeviceID: id, Action: "device_response_requested",
		Details: auditLine("Response action "+kind+" on "+id+" requested", fields...), IP: s.remoteIP(r)})
	writeJSON(w, http.StatusAccepted, map[string]any{"action": responseActionView(action),
		"capabilities": s.responseCapabilities(id)})
}

// ResponseAuditEvent is an audit entry of a response action for the
// console's audit log.
type ResponseAuditEvent struct {
	Actor    string
	DeviceID string
	Action   string
	Details  string
	IP       string
}

// SetResponseAudit names where the audit entries of response actions go
// (the console's audit log, about the device); nil for nowhere.
func (s *Server) SetResponseAudit(fn func(ResponseAuditEvent)) {
	if fn == nil {
		s.response.audit.Store(nil)
		return
	}
	s.response.audit.Store(&fn)
}

func (s *Server) responseAudit(e ResponseAuditEvent) {
	if fn := s.response.audit.Load(); fn != nil {
		(*fn)(e)
	}
}

// auditResponseEnded writes the audit entry of an action that ended.
func (s *Server) auditResponseEnded(action *db.ResponseAction) {
	fields := []string{"action=" + action.Kind, "action_id=" + action.ActionID, "status=" + action.Status}
	if action.Code != "" {
		fields = append(fields, "code="+action.Code)
	}
	if action.Revision > 0 {
		fields = append(fields, "revision="+strconv.FormatInt(action.Revision, 10))
	}
	s.responseAudit(ResponseAuditEvent{DeviceID: action.DeviceID, Action: "device_response_finished",
		Details: auditLine("Response action "+action.Kind+" on "+action.DeviceID+" ended "+action.Status, fields...)})
}

// auditResponseReleased writes the audit entry of a block or isolation
// that ended without a person.
func (s *Server) auditResponseReleased(deviceID, part, reason string, revision int64) {
	release := db.ResponseRelease
	if part == db.ResponseBlockSessions {
		release = db.ResponseAllowSessions
	}
	s.responseAudit(ResponseAuditEvent{DeviceID: deviceID, Action: "device_response_finished",
		Details: auditLine("Response action "+release+" on "+deviceID+" ended done", "action="+release,
			"status="+db.ResponseDone, "released_by="+reason, "revision="+strconv.FormatInt(revision, 10))})
}
