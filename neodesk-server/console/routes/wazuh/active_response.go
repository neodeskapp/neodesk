package wazuh

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// ActiveResponsePermission is what running Wazuh's active response on a
// device needs besides device.security_view: device.isolate, because the
// stock commands drop a device's traffic to an address, cut a route or
// disable an account, as strong as an isolation.
const ActiveResponsePermission = auth.PermDeviceIsolate

func registerActiveResponse(d *kit.Deps, h *handlers) {
	r := d.Router
	view := d.RequirePermission(SecurityViewPermission)
	run := d.RequirePermission(ActiveResponsePermission)
	const path = "/api/devices/{id}/wazuh/active-response"
	r.Get(path, h.activeResponse, d.RequireAuth, view)
	r.Post(path, h.runActiveResponse, d.RequireAuth, run, view)
}

// activeResponse answers GET .../active-response: the stock commands the
// device's linked agent can run, each with the field it reads.
func (h *handlers) activeResponse(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok || !h.stateDeviceAllowed(w, r) {
		return
	}
	connID := r.URL.Query().Get("connection_id")
	if len(connID) > 64 || (connID != "" && !core.DeviceIDPattern.MatchString(connID)) {
		h.badQuery(w, r, "connection_id")
		return
	}
	got, err := s.DeviceActiveResponse(r.Context(), r.PathValue("id"), connID)
	if h.arRefused(w, r, err) {
		return
	}
	kit.OK(w, r, got)
}

// runActiveResponse answers POST .../active-response {command, fields,
// connection_id, confirm}: confirm must be true, the command one the
// manager offers.
func (h *handlers) runActiveResponse(w http.ResponseWriter, r *http.Request) {
	s, ok := h.svc(w, r)
	if !ok || !h.stateDeviceAllowed(w, r) {
		return
	}
	body := kit.Body(r)
	command, _ := body.String("command")
	connID, _ := body.String("connection_id")
	fields := map[string]string{}
	if body.Has("fields") {
		raw := body.Raw("fields")
		if err := jsonStrings(raw, fields); err != nil {
			kit.FailCode(w, r, http.StatusBadRequest, kit.T(r, "api_errors.wazuh_ar_fields_invalid", nil), "invalid_fields")
			return
		}
	}
	if !body.Truthy("confirm") {
		kit.FailCode(w, r, http.StatusBadRequest, kit.T(r, "api_errors.wazuh_ar_confirm_required", nil), "confirm_required")
		return
	}
	id := r.PathValue("id")
	run, err := s.RunDeviceActiveResponse(r.Context(), id, connID, command, fields)
	if h.arRefused(w, r, err) {
		return
	}
	details := []string{run.ConnName + ": command " + run.Command + " on agent " + run.AgentID + " of device " + id}
	for k, v := range fields {
		details = append(details, k+"="+v)
	}
	_ = h.d.LogAction(withRefs(r, id, run.OrgID), "wazuh_active_response_requested", strings.Join(details, ", "))
	kit.JSON(w, r, http.StatusAccepted, struct {
		Success bool       `json:"success"`
		Run     core.ARRun `json:"run"`
	}{true, run})
}

// arRefused answers the errors of the active response routes.
func (h *handlers) arRefused(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	var fe *core.ARFieldError
	if errors.As(err, &fe) {
		vars := kit.Vars("field", fe.Field)
		if fe.Code == "protected_address" {
			vars = kit.Vars("field", fe.Field, "whose", kit.T(r, "api_errors.wazuh_ar_whose_"+fe.Reason, nil))
		}
		kit.FailCode(w, r, http.StatusBadRequest, kit.T(r, "api_errors.wazuh_ar_"+fe.Code, vars), fe.Code)
		return true
	}
	var refusal *core.ARRefusal
	if errors.As(err, &refusal) {
		kit.FailCode(w, r, http.StatusConflict, refusal.Error(), refusal.State)
		return true
	}
	var re *core.RequestError
	if errors.As(err, &re) {
		msg := re.Message
		if re.Code == 4000 || re.Status == http.StatusForbidden {
			msg = kit.T(r, "api_errors.wazuh_ar_permission_missing", nil)
		}
		kit.FailCode(w, r, http.StatusBadGateway, msg, "wazuh_refused")
		return true
	}
	return h.refused(w, r, err)
}

// jsonStrings reads a JSON object of texts into out.
func jsonStrings(raw []byte, out map[string]string) error {
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if len(m) > 4 {
		return errors.New("too many fields")
	}
	for k, v := range m {
		out[k] = v
	}
	return nil
}
