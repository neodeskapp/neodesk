// Package clientaudit reads what a device reports about a remote session
// (POST /api/audit/file and /api/audit/alarm): one parser for both
// listeners, the server's API and the console's own port, so the same
// report is taken or refused the same way, and one event for the bus.
//
// A report is a claim: the listener checks the device's ID and uuid, not
// a signature. The events say so (reported_by device), and an address in
// them is one the device named, never the address the report came from.
//
// The NeoDesk and stock RustDesk clients post a file transfer as id,
// uuid, peer_id, type (0 the device sent files, 1 it got them), path,
// is_file (a boolean) and info, a JSON text with ip, name (the
// controller's), num and files as [name, size] pairs of the ten largest
// (src/server/connection.rs post_file_audit), and an alarm as id, uuid,
// typ and info (post_alarm_audit). The older form with host_id,
// direction, num_files, files, ip, peer_name, alarm_type and details is
// read too. A field the body names itself wins.
package clientaudit

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/neodeskapp/neodesk/neodesk-server/events"
)

// Limits of what a report carries.
const (
	MaxIDLen       = 32
	MaxHostnameLen = 256
	MaxPathLen     = 1024
	MaxFiles       = 100
	MaxNumFiles    = 10000
	MaxDetailsLen  = 4096
	// eventDetailsLen is the most of an alarm's details an event carries.
	eventDetailsLen = 1024
)

// FileEntry is one file a report names.
type FileEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// File is a device's report of a file transfer.
type File struct {
	HostID, HostUUID string
	PeerID, PeerName string
	// IP is the controller's address as the device named it, "" for none.
	IP   string
	Path string
	// Direction is 0 when the device sent the files, 1 when it got them.
	Direction int
	IsFile    bool
	// NumFiles is how many files the transfer had; NumKnown says whether
	// the report said.
	NumFiles int
	NumKnown bool
	Files    []FileEntry
}

// Alarm is a device's report of an alarm.
type Alarm struct {
	HostID, PeerID string
	Type           int
	// Details are what the device added, as text.
	Details string
}

// alarmNames are the alarm types a device may report, by the names the
// session.alarm event gives them (the client's AlarmAuditType); 3 to 5 are
// from older clients.
var alarmNames = map[int]string{
	0: "ip_not_allowed", 1: "too_many_attempts", 2: "attempts_in_a_minute",
	3: "too_many_login_attempts", 4: "login_attempts_in_a_minute", 5: "login_attempts_in_an_hour",
	6: "ipv6_prefix_attempts", 7: "terminal_login_backoff", 8: "terminal_login_concurrency",
	9: "session_scope_violation", 10: "id_not_allowed",
}

// AlarmName is the name of an alarm type, "" for one no device reports.
func AlarmName(t int) string { return alarmNames[t] }

// Text is a JSON scalar as text, the way the listeners take IDs: a
// number without a fraction it doesn't have.
func Text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return fmt.Sprint(v)
}

// Cut is s with at most max characters, never inside a letter.
func Cut(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func wholeNumber(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > 1<<31 {
		return 0, false
	}
	return int(f), true
}

// first is the first value that is there: the body's own field, then the
// client's.
func first(vs ...any) any {
	for _, v := range vs {
		if v != nil && v != "" {
			return v
		}
	}
	return nil
}

// ParseFile reads a file transfer report; the second result is why it is
// refused (a 400 answer), "" when it is taken.
func ParseFile(body map[string]any) (File, string) {
	if body == nil {
		body = map[string]any{}
	}
	var info struct {
		IP    string  `json:"ip"`
		Name  string  `json:"name"`
		Num   *int    `json:"num"`
		Files [][]any `json:"files"`
	}
	if text, ok := body["info"].(string); ok {
		_ = json.Unmarshal([]byte(text), &info)
	}
	f := File{
		HostID:   Cut(Text(first(body["host_id"], body["id"])), MaxIDLen),
		HostUUID: Cut(Text(body["host_uuid"]), MaxIDLen),
		PeerID:   Cut(Text(body["peer_id"]), MaxIDLen),
		PeerName: Cut(Text(first(body["peer_name"], info.Name)), MaxHostnameLen),
		IP:       Cut(Text(first(body["ip"], info.IP)), 64),
		Path:     Cut(Text(body["path"]), MaxPathLen),
		IsFile:   true,
	}
	if f.HostID == "" {
		return f, "host_id is required"
	}
	// a value that is no number counts as none, as both listeners always
	// took it; a number that is no direction is refused
	if v, isNumber := first(body["direction"], body["type"]).(float64); isNumber {
		d, ok := wholeNumber(v)
		if !ok || (d != 0 && d != 1) {
			return f, "Invalid direction"
		}
		f.Direction = d
	}
	switch v := body["is_file"].(type) {
	case bool:
		f.IsFile = v
	case float64:
		f.IsFile = v != 0
	}
	if v, isNumber := body["num_files"].(float64); isNumber {
		n, ok := wholeNumber(v)
		if !ok || n < 0 || n > MaxNumFiles {
			return f, "Invalid num_files"
		}
		f.NumFiles, f.NumKnown = n, true
	} else if info.Num != nil && *info.Num >= 0 && *info.Num <= MaxNumFiles {
		f.NumFiles, f.NumKnown = *info.Num, true
	}
	var list []any
	if l, ok := body["files"].([]any); ok {
		list = l
	} else {
		for _, pair := range info.Files {
			list = append(list, any(pair))
		}
	}
	for _, e := range list {
		if len(f.Files) == MaxFiles {
			break
		}
		var entry FileEntry
		switch x := e.(type) {
		case map[string]any:
			entry.Name = Text(x["name"])
			entry.Size = size(x["size"])
		case []any:
			if len(x) > 0 {
				entry.Name = Text(x[0])
			}
			if len(x) > 1 {
				entry.Size = size(x[1])
			}
		case string:
			entry.Name = x
		default:
			continue
		}
		entry.Name = Cut(entry.Name, MaxPathLen)
		f.Files = append(f.Files, entry)
	}
	if !f.NumKnown && len(list) > 0 {
		f.NumFiles, f.NumKnown = len(list), len(list) <= MaxFiles
	}
	return f, ""
}

// size is a file size of a report: a whole number of bytes, 0 for anything
// else and for less than nothing.
func size(v any) int64 {
	f, ok := v.(float64)
	if !ok || f < 0 || f != math.Trunc(f) || f > math.MaxInt64/2 {
		return 0
	}
	return int64(f)
}

// FilesJSON is the files as the listeners store them (files_json).
func (f File) FilesJSON() string {
	if len(f.Files) == 0 {
		return "[]"
	}
	b, err := json.Marshal(f.Files)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// ParseAlarm reads an alarm report; the second result is why it is
// refused (a 400 answer), "" when it is taken.
func ParseAlarm(body map[string]any) (Alarm, string) {
	if body == nil {
		body = map[string]any{}
	}
	a := Alarm{
		HostID: Cut(Text(first(body["host_id"], body["id"])), MaxIDLen),
		PeerID: Cut(Text(body["peer_id"]), MaxIDLen),
	}
	if v, isNumber := first(body["alarm_type"], body["typ"]).(float64); isNumber {
		t, ok := wholeNumber(v)
		if !ok || alarmNames[t] == "" {
			return a, "Invalid alarm_type (0-10)"
		}
		a.Type = t
	}
	switch d := first(body["details"], body["info"]).(type) {
	case nil:
		a.Details = "{}"
	case string:
		a.Details = d
	default:
		if b, err := json.Marshal(d); err == nil {
			a.Details = string(b)
		} else {
			a.Details = "{}"
		}
	}
	return a, ""
}

// Address is the address an alarm's details name ("ip"), the one the
// device refused; "" when they name none.
func (a Alarm) Address() string {
	var d struct {
		IP any `json:"ip"`
	}
	if json.Unmarshal([]byte(a.Details), &d) != nil {
		return ""
	}
	return Cut(Text(d.IP), 64)
}

// Event is the bus event of a file transfer the listener stored
// (events.EventFileTransfer): the largest file it names, how many there
// were and their size together when the report lists every file, and the
// folder. A count or size the report doesn't give is left out.
func (f File) Event() events.Event {
	largest, most := "", int64(-1)
	var total uint64
	for _, e := range f.Files {
		if e.Size > most {
			largest, most = e.Name, e.Size
		}
		total += uint64(e.Size)
		if total > math.MaxInt64 {
			total = math.MaxInt64
		}
	}
	direction := "download"
	if f.Direction == 1 {
		direction = "upload"
	}
	data := map[string]string{
		"host_id": f.HostID, "peer_id": f.PeerID, "peer_name": f.PeerName, "ip": f.IP,
		"direction": direction, "path": f.Path, "file_name": largest,
	}
	if f.NumKnown {
		data["file_count"] = strconv.Itoa(f.NumFiles)
		if len(f.Files) > 0 && len(f.Files) == f.NumFiles {
			data["size"] = strconv.FormatUint(total, 10)
		}
	}
	return events.Event{Type: events.EventFileTransfer, Data: data}
}

// Event is the bus event of an alarm the listener stored
// (events.EventSessionAlarm).
func (a Alarm) Event() events.Event {
	return events.Event{Type: events.EventSessionAlarm, Data: map[string]string{
		"host_id": a.HostID, "peer_id": a.PeerID, "ip": a.Address(),
		"alarm": AlarmName(a.Type), "alarm_type": strconv.Itoa(a.Type), "details": Cut(a.Details, eventDetailsLen),
	}}
}

// Values reads a JSON object's members into plain values, as
// encoding/json gives them; raw is each member's JSON text.
func Values(raw map[string]json.RawMessage) map[string]any {
	out := make(map[string]any, len(raw))
	for k, r := range raw {
		var v any
		if json.Unmarshal(r, &v) == nil {
			out[k] = v
		}
	}
	return out
}
