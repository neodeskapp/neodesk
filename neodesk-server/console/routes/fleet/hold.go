package fleet

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/maintenance"
)

// holdTypes are the task types that can hold the alerts of their devices
// while they run.
var holdTypes = map[string]bool{"update": true, "install": true, "restart": true, "script": true}

// createTask is POST /api/panel/fleet/tasks: the create route, and with
// hold_alerts: true (types update, install, restart and script, run now
// or once) a maintenance window for the task's devices that runs from the
// task's start until its last device reported, plus the grace time. The
// answer carries the window as maintenance_window.
func (h *handlers) createTask(d *kit.Deps) http.HandlerFunc {
	// the API server's task route
	path := "/fleet/tasks"
	plain := h.create(path)
	return func(w http.ResponseWriter, r *http.Request) {
		body := spread(goapipath.RequestBody(r))
		taskType, _ := body.Get("type").(string)
		if !goapi.Truthy(body.Get("hold_alerts")) || !holdTypes[taskType] || d.Maintenance == nil {
			// without the option the route is the plain create, answers
			// included
			plain(w, r)
			return
		}
		body.Delete("hold_alerts")
		creator := "admin"
		if user := kit.User(r); user != nil && user.Username != "" {
			creator = user.Username
		}
		body.Set("created_by", creator)
		resp, err := h.api.Request(r.Context(), http.MethodPost, path, goapipath.Body(body))
		if err != nil {
			status, data := goapipath.FailureOf(err, "Go server unreachable")
			goapipath.WriteJSON(w, r, status, data)
			return
		}
		data := resp.Data()
		if obj, ok := data.(*goapi.Object); ok && resp.Status == http.StatusCreated {
			if win := h.openWindow(r, d, obj, body, creator); win != nil {
				obj.Set("maintenance_window", win)
			}
		}
		goapipath.WriteJSON(w, r, resp.Status, data)
	}
}

// openWindow makes the window of a task the API server created.
func (h *handlers) openWindow(r *http.Request, d *kit.Deps, created, body *goapi.Object, creator string) *maintenance.Window {
	var devices []string
	if list, ok := created.Get("devices").([]any); ok {
		for _, v := range list {
			if id, ok := v.(string); ok {
				devices = append(devices, id)
			}
		}
	}
	id := textOf(created.Get("id"))
	if len(devices) == 0 || id == "" {
		return nil
	}
	now := time.Now()
	start := now
	switch textOf(body.Get("schedule_type")) {
	case "", "immediate":
	case "once":
		at, err := time.ParseInLocation("2006-01-02T15:04", textOf(body.Get("schedule_value")), d.Maintenance.ServerZone(r.Context()))
		if err != nil {
			return nil
		}
		start = at
	default:
		// a repeating task: hold its runs with a repeating window instead
		return nil
	}
	name := strings.TrimSpace(textOf(body.Get("name")))
	if name == "" {
		name = "#" + id
	}
	// A window's name has up to 120 characters, also after "Fleet task "
	name = "Fleet task " + name
	if r := []rune(name); len(r) > 120 {
		name = string(r[:119]) + "…"
	}
	win := &maintenance.Window{
		Name: name, Scope: strings.Join(devices, "\n"), Schedule: maintenance.Once,
		StartMS: httpx.MilliTime(start.UnixMilli()), GraceMin: maintenance.DefaultGraceMin, Days: []string{},
		Source: maintenance.SourceFleetTask, FleetTaskID: id,
		CreatedBy: creator, CreatedByID: kit.UserID(r), CreatedMS: httpx.MilliTime(now.UnixMilli()), UpdatedMS: httpx.MilliTime(now.UnixMilli()),
	}
	if g, ok := body.Get("hold_grace_min").(float64); ok && g >= 0 && g <= maintenance.MaxGraceMin {
		win.GraceMin = int(g)
	}
	if err := maintenance.InsertWindow(r.Context(), d.Store, win); err != nil {
		if d.Log != nil {
			d.Log.Child("Maintenance").Error("Window of fleet task "+id+" not made:", err)
		}
		return nil
	}
	d.Maintenance.Invalidate()
	_ = d.LogAction(r, "maintenance_window_created", "Window "+win.ID+": "+win.Name+", fleet task "+id+", "+strconv.Itoa(len(devices))+" devices")
	d.Maintenance.Sweep(r.Context())
	return win
}

// textOf is a JSON value as text: a text as it is, a number in digits.
func textOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}
