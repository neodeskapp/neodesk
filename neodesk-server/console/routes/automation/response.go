package automation

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// The fence of automatic isolation and the log of automatic responses
// (api/response_auto.go): GET /api/automation/response shows both, PUT
// /api/automation/response/fence switches automatic isolation on or off
// and sets its caps. The log is the server's table device_response_auto.

// The caps' bounds as the API server applies them.
const (
	fencePerHourDefault       = 10
	fencePerSourceHourDefault = 5
	fencePerHourMax           = 1000
)

type fenceView struct {
	AutoIsolate        bool `json:"auto_isolate"`
	PerHourCount       int  `json:"per_hour_count"`
	PerSourceHourCount int  `json:"per_source_hour_count"`
}

func viewOf(f alerts.ResponseFence) fenceView {
	v := fenceView{AutoIsolate: f.AutoIsolate, PerHourCount: f.PerHour, PerSourceHourCount: f.PerSourceHour}
	if v.PerHourCount < 1 {
		v.PerHourCount = fencePerHourDefault
	}
	if v.PerSourceHourCount < 1 {
		v.PerSourceHourCount = fencePerSourceHourDefault
	}
	if v.PerSourceHourCount > v.PerHourCount {
		v.PerSourceHourCount = v.PerHourCount
	}
	return v
}

type autoEntry struct {
	ID         int64  `json:"id"`
	CreatedAt  string `json:"created_at"`
	DeviceID   string `json:"device_id"`
	Action     string `json:"action"`
	Source     string `json:"source"`
	SourceName string `json:"source_name"`
	Account    string `json:"account"`
	Alert      string `json:"alert"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
	ActionID   string `json:"action_id"`
	Until      any    `json:"until"`
}

type responseAnswer struct {
	Success bool        `json:"success"`
	Fence   fenceView   `json:"fence"`
	Entries []autoEntry `json:"entries"`
}

// responseLog answers GET /api/automation/response?source=&outcome=&limit=.
func (h *handlers) responseLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			fail(w, r, http.StatusBadRequest, "Invalid limit: 1 to 500")
			return
		}
		limit = n
	}
	where, args := "", []any{}
	if v := q.Get("source"); v != "" {
		where, args = where+" AND source = ?", append(args, v)
	}
	if v := q.Get("outcome"); v != "" {
		switch v {
		case "issued", "dry_run", "refused", "skipped", "capped":
		default:
			fail(w, r, http.StatusBadRequest, "Invalid outcome: issued, dry_run, refused, skipped or capped")
			return
		}
		where, args = where+" AND outcome = ?", append(args, v)
	}
	args = append(args, limit)
	rows, err := h.db.Query(r.Context(), `SELECT id, created_at, device_id, kind, source, source_name, account, alert, outcome, reason,
		action_id, until FROM device_response_auto WHERE 1 = 1`+where+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		h.serverError(w, r, "Automatic responses error", err)
		return
	}
	defer rows.Close()
	out := responseAnswer{Success: true, Fence: viewOf(alerts.ReadResponseFence(r.Context(), h.db)), Entries: []autoEntry{}}
	for rows.Next() {
		var e autoEntry
		var created, until string
		if err := rows.Scan(&e.ID, &created, &e.DeviceID, &e.Action, &e.Source, &e.SourceName, &e.Account, &e.Alert, &e.Outcome,
			&e.Reason, &e.ActionID, &until); err != nil {
			h.serverError(w, r, "Automatic responses error", err)
			return
		}
		e.CreatedAt = utcTime(created)
		if until != "" {
			e.Until = utcTime(until)
		}
		out.Entries = append(out.Entries, e)
	}
	if err := rows.Err(); err != nil {
		h.serverError(w, r, "Automatic responses error", err)
		return
	}
	kit.JSON(w, r, http.StatusOK, out)
}

// utcTime writes a stored RFC 3339 time as the console's API writes times.
func utcTime(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return s
}

// setFence answers PUT /api/automation/response/fence. Switching
// automatic isolation on, or changing its caps, needs device.isolate as
// well; switching it off needs only server.config.
func (h *handlers) setFence(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AutoIsolate        *bool `json:"auto_isolate"`
		PerHourCount       *int  `json:"per_hour_count"`
		PerSourceHourCount *int  `json:"per_source_hour_count"`
		// Confirm says the caller read what switching it on means
		Confirm bool `json:"confirm"`
	}
	in := kit.Body(r)
	known := map[string]bool{"auto_isolate": true, "per_hour_count": true, "per_source_hour_count": true, "confirm": true}
	raw := map[string]json.RawMessage{}
	for _, key := range in.Keys() {
		if !known[key] {
			fail(w, r, http.StatusBadRequest, "Invalid body: an object with auto_isolate, per_hour_count, per_source_hour_count and confirm")
			return
		}
		raw[key] = in.Raw(key)
	}
	joined, _ := json.Marshal(raw)
	if err := json.Unmarshal(joined, &body); err != nil {
		fail(w, r, http.StatusBadRequest, "Invalid body: an object with auto_isolate, per_hour_count, per_source_hour_count and confirm")
		return
	}
	f := alerts.ReadResponseFence(r.Context(), h.db)
	before := viewOf(f)
	if body.AutoIsolate != nil {
		f.AutoIsolate = *body.AutoIsolate
	}
	for _, c := range []struct {
		in   *int
		dst  *int
		name string
	}{{body.PerHourCount, &f.PerHour, "per_hour_count"}, {body.PerSourceHourCount, &f.PerSourceHour, "per_source_hour_count"}} {
		if c.in == nil {
			continue
		}
		if *c.in < 1 || *c.in > fencePerHourMax {
			fail(w, r, http.StatusBadRequest, "Invalid "+c.name+": 1 to 1000 isolations an hour")
			return
		}
		*c.dst = *c.in
	}
	after := viewOf(f)
	if after.PerSourceHourCount > after.PerHourCount {
		fail(w, r, http.StatusBadRequest, "Invalid per_source_hour_count: at most per_hour_count")
		return
	}
	widens := (after.AutoIsolate && !before.AutoIsolate) || (after.AutoIsolate &&
		(after.PerHourCount > before.PerHourCount || after.PerSourceHourCount > before.PerSourceHourCount))
	if widens && !kit.HasPermission(r, "device.isolate") {
		fail(w, r, http.StatusForbidden, "Only an account that may isolate devices (device.isolate) can switch automatic isolation on or raise its caps")
		return
	}
	if after.AutoIsolate && !before.AutoIsolate && !body.Confirm {
		fail(w, r, http.StatusBadRequest, "Switching automatic isolation on needs confirm: true. Rules and workflows may then cut devices off the network by themselves, within the caps, for at most 24 hours each")
		return
	}
	if err := alerts.WriteResponseFence(r.Context(), h.db, f); err != nil {
		h.serverError(w, r, "Fence error", err)
		return
	}
	_ = h.d.LogAction(r, "response_fence_changed", "Automatic isolation "+map[bool]string{true: "on", false: "off"}[after.AutoIsolate]+
		", at most "+strconv.Itoa(after.PerHourCount)+" an hour, "+strconv.Itoa(after.PerSourceHourCount)+" per rule or workflow")
	kit.JSON(w, r, http.StatusOK, struct {
		Success bool      `json:"success"`
		Fence   fenceView `json:"fence"`
	}{true, after})
}
