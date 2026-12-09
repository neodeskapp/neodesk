package automation

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/access"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapi"
	"github.com/neodeskapp/neodesk/neodesk-server/console/goapipath"
	"github.com/neodeskapp/neodesk/neodesk-server/console/jsbind"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A command of this tab goes to its device as a fleet task (#856): the
// fleet queues it in the sealed heartbeat answer, which NeoDesk clients
// read, and keeps its run's state and output. The command's row names
// the task and takes the run's state each time the commands are read.

// fleetTypes are the fleet task types the command types run as: a script
// in the device's own shell (PowerShell on Windows, sh elsewhere), and a
// restart of the computer.
var fleetTypes = map[string]string{"shell": "script", "reboot": "restart"}

// fleetTasksPath is the API server's route the fleet page creates its
// tasks with.
const fleetTasksPath = "/fleet/tasks"

// deviceScope is the device scope of the request's account, nil when it
// sees every device: whether there is a limit is decided first, and only
// for an account that has one is the scope read over every device of the
// device layer, deleted ones included, which knows their folders and tags.
func (h *handlers) deviceScope(r *http.Request) (*access.DeviceScope, error) {
	ctx := r.Context()
	return h.d.DeviceGroups.LimitedScope(ctx, kit.User(r), func() []*goapi.Object {
		return h.d.Backend.GetAllDevices(ctx, goapi.DeviceFilters{IncludeDeleted: true})
	})
}

// inFleetSection lets a request on when the account's panel access
// reaches the fleet section at the level the method needs there, as the
// fleet page's own routes ask: a command is a fleet task, so a policy or
// an API token that keeps the account out of the fleet keeps it out of
// the commands too.
func (h *handlers) inFleetSection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := kit.Access(r)
		section := c.Section
		verdict := c.GuardRoute(r.Method, "/api/panel/fleet/tasks", nil)
		c.Section = section
		if !verdict.Decision.Passed() {
			h.d.Refuse(w, r, verdict.Decision)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type commandSent struct {
	Success bool    `json:"success"`
	Command *record `json:"command"`
}

// fleetCreated is what the API server answers a new fleet task with.
type fleetCreated struct {
	ID int64 `json:"id"`
}

// sendCommand answers POST commands with the body {device_id,
// command_type?, payload} and the command as it is stored, once its fleet
// task is queued for the device.
//
// The device has to be the id, as text, of a device the API server knows
// and the account's device scope holds (403 otherwise), the type, when
// given, shell or reboot, and the payload, for shell, a script that is
// not blank; reboot takes none. The fleet then decides as for a task of
// the fleet page: a device whose app takes no fleet work is refused with
// the fleet's answer, and so is any other refusal of the fleet.
func (h *handlers) sendCommand(w http.ResponseWriter, r *http.Request) {
	body := kit.Body(r)
	device := jsbind.Of(body.Get("device_id"))
	if !device.Truthy() {
		fail(w, r, http.StatusBadRequest, "device_id is required")
		return
	}
	if !device.IsString() {
		fail(w, r, http.StatusBadRequest, "Invalid device_id")
		return
	}
	commandType := jsbind.Of(body.Get("command_type"))
	if commandType.Truthy() && !oneOf(commandTypes, commandType) {
		fail(w, r, http.StatusBadRequest, "Invalid command_type. Valid: shell, reboot")
		return
	}
	commandType = commandType.Or(jsbind.String("shell"))
	payload := jsbind.Of(body.Get("payload"))
	script := ""
	if commandType.Str() == "shell" {
		if !payload.IsString() || jsbind.Trim(payload.Str()) == "" {
			fail(w, r, http.StatusBadRequest, "payload is required")
			return
		}
		script = jsbind.Trim(payload.Str())
	}
	if h.d.GoAPI.GetPeer(r.Context(), device.Str()) == nil {
		fail(w, r, http.StatusBadRequest, "Unknown device")
		return
	}
	scope, err := h.deviceScope(r)
	if err != nil {
		h.serverError(w, r, "Command create error", err)
		return
	}
	if !scope.Has(device.Str()) {
		fail(w, r, http.StatusForbidden, "Device is outside your device scope")
		return
	}

	creator := kit.User(r).Username
	task := goapi.NewObject(
		"name", "Remote command: "+commandType.Str()+" on "+device.Str(),
		"type", fleetTypes[commandType.Str()],
		"targets", device.Str(),
		"script", script,
		"created_by", creator,
	)
	resp, err := h.d.GoAPI.Post(r.Context(), fleetTasksPath, goapipath.Body(task))
	if err != nil {
		status, data := goapipath.FailureOf(err, "Go server unreachable")
		goapipath.WriteJSON(w, r, status, data)
		return
	}
	var created fleetCreated
	if err := resp.Decode(&created); err != nil || created.ID <= 0 {
		h.serverError(w, r, "Command create error", errNoTask)
		return
	}
	command, err := createCommand(r.Context(), h.db, newCommand{
		DeviceID:    device,
		CommandType: commandType.Str(),
		Payload:     script,
		CreatedBy:   creator,
		FleetTaskID: created.ID,
	})
	if err != nil {
		h.serverError(w, r, "Command create error", err)
		return
	}
	h.log.Info("Command sent to " + device.Str() + " as fleet task " + strconv.FormatInt(created.ID, 10) + ": " + commandType.Str())
	kit.JSON(w, r, http.StatusCreated, commandSent{Success: true, Command: command})
}

type commandError string

func (e commandError) Error() string { return string(e) }

// errNoTask is an answer of the API server to a new task without its id.
const errNoTask = commandError("the fleet answered without a task id")

type commandList struct {
	Commands []record `json:"commands"`
	Total    int      `json:"total"`
}

// commands answers GET commands?device_id=&status=&limit=: the commands
// of the devices in the account's device scope, the one created last
// first, each without its result (see listCommands), after the open ones
// took the state of their fleet runs. Each filter is one text, and an
// empty one does not filter; the limit is limitOf's. Anything else is
// refused with 400.
func (h *handlers) commands(w http.ResponseWriter, r *http.Request) {
	var filter commandFilter
	if !readFilters(w, r, filterInto{"device_id", &filter.DeviceID}, filterInto{"status", &filter.Status}) {
		return
	}
	limit, ok := limitOf(r)
	if !ok {
		fail(w, r, http.StatusBadRequest, "Invalid limit")
		return
	}
	filter.Limit = limit
	scope, err := h.deviceScope(r)
	if err != nil {
		h.serverError(w, r, "Commands list error", err)
		return
	}
	if !scope.Unlimited() {
		filter.Devices = scope.IDs()
		filter.Limited = true
	}
	h.settleOpenCommands(r.Context(), nil)
	commands, err := listCommands(r.Context(), h.db, filter)
	if err != nil {
		h.serverError(w, r, "Commands list error", err)
		return
	}
	kit.JSON(w, r, http.StatusOK, commandList{Commands: commands, Total: len(commands)})
}

// command answers GET commands/{id}: the command with its result, after
// it took the state of its fleet run. A command for a device outside the
// account's device scope is not found.
func (h *handlers) command(w http.ResponseWriter, r *http.Request) {
	id, ok := idOf(r)
	if !ok {
		fail(w, r, http.StatusNotFound, "Command not found")
		return
	}
	command, err := commandByID(r.Context(), h.db, id)
	if err != nil {
		h.serverError(w, r, "Command get error", err)
		return
	}
	if command != nil {
		scope, err := h.deviceScope(r)
		if err != nil {
			h.serverError(w, r, "Command get error", err)
			return
		}
		if !scope.Has(command.text("device_id")) {
			command = nil
		}
	}
	if command == nil {
		fail(w, r, http.StatusNotFound, "Command not found")
		return
	}
	if h.settleOpenCommands(r.Context(), &id) {
		if command, err = commandByID(r.Context(), h.db, id); err != nil || command == nil {
			h.serverError(w, r, "Command get error", err)
			return
		}
	}
	kit.JSON(w, r, http.StatusOK, command)
}

// fleetTaskRuns is what the API server answers for one fleet task.
type fleetTaskRuns struct {
	Runs []fleetRun `json:"runs"`
}

// fleetRun is one device's part of a run of a fleet task.
type fleetRun struct {
	ID         int64  `json:"id"`
	Batch      int    `json:"batch"`
	Status     string `json:"status"`
	Output     string `json:"output"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

// commandStatus is the command's state for a fleet run's: the fleet's own
// names, with success as completed, the name the commands always had.
func commandStatus(run string) string {
	if run == "success" {
		return "completed"
	}
	return run
}

// maxSettled is how many open commands one read brings up to date.
const maxSettled = 100

// settleOpenCommands gives the open commands with a fleet task, or only
// the one with the id, the state, output and times of the task's latest
// run. A task the fleet no longer has (someone deleted it on the fleet
// page) ends its command as cancelled. A task the API server cannot
// answer for now leaves its command as it is. It reports whether a
// command changed.
func (h *handlers) settleOpenCommands(ctx context.Context, only *jsbind.Value) bool {
	var q query
	q.add("SELECT id, fleet_task_id FROM remote_commands WHERE fleet_task_id IS NOT NULL AND status IN ('pending', 'running')")
	if only != nil {
		q.add(" AND id = ?", *only)
	}
	q.add(" ORDER BY id DESC LIMIT ?", jsbind.Number(maxSettled))
	open, err := q.rows(ctx, h.db, "list the open remote commands")
	if err != nil {
		h.log.Error("Open commands error:", err)
		return false
	}
	changed := false
	for _, command := range open {
		task := command.text("fleet_task_id")
		resp, err := h.d.GoAPI.Get(ctx, fleetTasksPath+"/"+goapi.EncodeURIComponent(task))
		var run *fleetRun
		switch {
		case err != nil && goapi.AsError(err).Status() == http.StatusNotFound:
			run = &fleetRun{Status: "cancelled"}
		case err != nil:
			continue
		default:
			var answer fleetTaskRuns
			if resp.Decode(&answer) != nil {
				continue
			}
			for i := range answer.Runs {
				if run == nil || answer.Runs[i].Batch > run.Batch || answer.Runs[i].Batch == run.Batch && answer.Runs[i].ID > run.ID {
					run = &answer.Runs[i]
				}
			}
		}
		if run == nil {
			continue
		}
		done, err := settleCommand(ctx, h.db, command.number("id"), *run)
		if err != nil {
			h.log.Error("Command settle error:", err)
			continue
		}
		changed = changed || done
	}
	return changed
}

// settleCommand writes a fleet run's state onto an open command. It
// reports whether the row changed.
func settleCommand(ctx context.Context, db *store.DB, id jsbind.Value, run fleetRun) (bool, error) {
	status := commandStatus(run.Status)
	if status == "pending" {
		return false, nil
	}
	result := any(nil)
	if run.Output != "" {
		result = run.Output
	}
	at := func(text string) any {
		t, err := time.Parse(time.RFC3339Nano, text)
		if err != nil || t.IsZero() {
			return nil
		}
		if db.IsPostgres() {
			return t
		}
		return store.SQLiteTime(t)
	}
	started, finished := at(run.StartedAt), at(run.FinishedAt)
	if status != "running" && finished == nil {
		finished = at(time.Now().UTC().Format(time.RFC3339))
	}
	if status == "running" {
		finished = nil
	}
	n, err := db.Exec(ctx, `UPDATE remote_commands SET status = ?, result = ?,
		executed_at = COALESCE(?, executed_at), completed_at = ?
		WHERE id = ? AND status IN ('pending', 'running') AND (status <> ? OR COALESCE(result, '') <> COALESCE(?, ''))`,
		status, result, started, finished, int64(id.ToNumber()), status, result)
	if err != nil {
		return false, err
	}
	rows, _ := n.RowsAffected()
	return rows > 0, nil
}
