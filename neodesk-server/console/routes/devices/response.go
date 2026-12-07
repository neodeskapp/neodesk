package devices

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
)

// The device's response actions (docs/device-response.md): the console
// passes them to the API server as the signed-in account, which checks
// the action's own permission (device.respond, device.isolate), keeps the
// device scope and writes the audit entries, refusals included.
//
//	GET  /api/devices/{id}/response                    what the device can do, its block and isolation, its actions
//	POST /api/devices/{id}/response                    take one action
//	POST /api/devices/{id}/response/{actionId}/cancel  withdraw an open one

// response answers GET /api/devices/{id}/response.
func (h *handlers) response(w http.ResponseWriter, r *http.Request) {
	a, err := h.askAsAccount(r, http.MethodGet, "/peers/"+url.PathEscape(r.PathValue("id"))+"/response", nil)
	h.passResponse(w, r, a, err)
}

// takeResponse answers POST /api/devices/{id}/response with the action and
// its members (title, text, wait_seconds, duration_minutes,
// override_protected).
func (h *handlers) takeResponse(w http.ResponseWriter, r *http.Request) {
	a, err := h.askAsAccount(r, http.MethodPost, "/peers/"+url.PathEscape(r.PathValue("id"))+"/response", goapipath.RequestBody(r))
	h.passResponse(w, r, a, err)
}

// cancelResponse answers POST /api/devices/{id}/response/{actionId}/cancel.
func (h *handlers) cancelResponse(w http.ResponseWriter, r *http.Request) {
	path := "/peers/" + url.PathEscape(r.PathValue("id")) + "/response/" + url.PathEscape(r.PathValue("actionId")) + "/cancel"
	a, err := h.askAsAccount(r, http.MethodPost, path, nil)
	h.passResponse(w, r, a, err)
}

// passResponse answers with the API server's status and body as they are:
// a refusal keeps its members (the capability that is missing, the reasons
// a host is protected), which the panel shows.
func (h *handlers) passResponse(w http.ResponseWriter, r *http.Request, a apiAnswer, err error) {
	if err != nil {
		h.serverError(w, r, "Response action error:", err)
		return
	}
	var data any
	if json.Unmarshal(a.body, &data) != nil {
		answer(w, r, http.StatusBadGateway, failure{Error: "bad_answer"})
		return
	}
	answer(w, r, a.status, data)
}
