package encode

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// Server is the NeoDesk server that sends the events.
type Server struct {
	Name     string
	URL      string // the console's address, for device links
	Version  string
	Instance string // the instance of a cluster
}

// Device is what the target knows of an event's device beyond the
// event itself.
type Device struct {
	// Known marks a device the server has: its events get device.link.
	Known        bool
	Name         string // used when the event names none
	OS           string
	OSVersion    string
	IP           string
	Version      string // of the NeoDesk app
	WazuhAgentID string // of the linked Wazuh agent
}

// Input is what the target adds to an event: the server, the names of
// the event's organization and device, and the custom device fields when
// the target sends them. The wiring fills one per event.
type Input struct {
	Server  Server
	OrgName string
	Device  Device
	// SendFields switches the custom device fields on. Off by default.
	SendFields bool
	// Fields are the device's field values as the target may see them,
	// from integrations.Service.FieldsFor: never a restricted field, and
	// for a target of an organization only the fields of the server and
	// of that organization. The encoder adds its own rules on top: the
	// catalogue's key form, and only values that are text, numbers, yes
	// or no.
	Fields map[string]any
}

// ErrLoop is what Encode returns, wrapped in a *LoopError, for an event
// whose data came from Wazuh: it never goes back.
var ErrLoop = errors.New("the event came from Wazuh and is not sent back to it")

// LoopError is the refusal of an event whose data came from Wazuh.
type LoopError struct {
	ID     string
	Source string
}

func (e *LoopError) Error() string {
	return fmt.Sprintf("event %s: source %s: %v", e.ID, e.Source, ErrLoop)
}

func (e *LoopError) Unwrap() error { return ErrLoop }

// ErrRefused is the reason of an event the encoder can't make a line of:
// an unknown type or source, no id, no time, an audit entry without its
// action, a line that can't be cut under the limit. The error says which.
var ErrRefused = errors.New("event not encoded")

// ErrOwnBug wraps a line the encoder made that fails catalogue.Check. It
// is a bug in the encoder, never written anywhere; CheckFailures counts
// them.
var ErrOwnBug = errors.New("the encoder made a line that fails the catalogue's check")

var checkFailures atomic.Uint64

// CheckFailures is how many lines the encoder made that failed the
// catalogue's check since the process started. The wiring exports it as
// a metric; anything above 0 is a bug here.
func CheckFailures() uint64 { return checkFailures.Load() }

// Encode turns one event of the queue into the line Wazuh gets: one JSON
// object in the catalogue's field table, without the newline. It returns
// an error instead of a line that would fail catalogue.Check.
func Encode(ev integrations.Event, in Input) ([]byte, error) {
	switch ev.Source {
	case "", "neodesk":
	case integrations.SourceWazuh:
		return nil, &LoopError{ID: ev.ID, Source: ev.Source}
	default:
		return nil, fmt.Errorf("%w: event %s has the unknown source %q", ErrRefused, ev.ID, clip(ev.Source))
	}
	m, ok := mappers[ev.Type]
	if !ok {
		return nil, fmt.Errorf("%w: no mapping for the event type %q", ErrRefused, clip(string(ev.Type)))
	}
	typeRow, ok := catalogue.Lookup(catalogue.Event, string(ev.Type))
	if !ok {
		return nil, fmt.Errorf("%w: the catalogue has no row for the event type %q", ErrRefused, ev.Type)
	}
	id := clean(ev.ID)
	if empty(id) {
		return nil, fmt.Errorf("%w: event of type %s without an id", ErrRefused, ev.Type)
	}
	if ev.OccurredAt.IsZero() {
		return nil, fmt.Errorf("%w: event %s without a time", ErrRefused, id)
	}
	at := ev.OccurredAt.UTC()
	if at.Year() < 1 || at.Year() > 9999 {
		return nil, fmt.Errorf("%w: event %s has a time outside the years 1 to 9999", ErrRefused, id)
	}

	e := &event{in: in, ev: ev, data: normalize(ev.Data), l: newLine()}
	e.action = strings.ReplaceAll(string(ev.Type), ".", "_")
	e.category = string(typeRow.Category)
	e.level = typeRow.Level
	if err := m(e); err != nil {
		return nil, fmt.Errorf("%w: event %s: %v", ErrRefused, id, err)
	}
	severity := e.severity
	if severity == "" {
		severity = catalogue.Severity(e.level)
	}

	l := e.l
	l.str("integration", "neodesk")
	l.num("neodesk.schema", 1)
	l.str("neodesk.event.id", id)
	l.str("neodesk.event.type", string(ev.Type))
	l.str("neodesk.event.category", e.category)
	l.str("neodesk.event.action", e.action)
	l.str("neodesk.event.outcome", catalogue.Outcome(string(ev.Type), e.action))
	l.str("neodesk.event.severity", severity)
	l.str("neodesk.event.time", at.Format("2006-01-02T15:04:05.000Z"))
	l.str("neodesk.event.origin", "server")
	l.str("neodesk.event.source", "neodesk")
	l.str("neodesk.event.subject", first(e.subject, ev.Subject, typeRow.Description))
	l.str("neodesk.link", ev.Link)

	l.str("neodesk.server.name", in.Server.Name)
	l.str("neodesk.server.url", in.Server.URL)
	l.str("neodesk.server.version", in.Server.Version)
	l.str("neodesk.server.instance", in.Server.Instance)

	if !empty(ev.OrganizationID) {
		l.str("neodesk.org.id", ev.OrganizationID)
		l.str("neodesk.org.name", in.OrgName)
	}
	e.device()

	out, err := l.encode()
	if err != nil {
		return nil, fmt.Errorf("%w: event %s: %v", ErrRefused, id, err)
	}
	if err := catalogue.Check(out); err != nil {
		checkFailures.Add(1)
		return nil, fmt.Errorf("%w: event %s of type %s: %v", ErrOwnBug, id, ev.Type, err)
	}
	return out, nil
}

// event is one event while it is encoded.
type event struct {
	in       Input
	ev       integrations.Event
	data     map[string]any
	l        *line
	action   string // event.action
	category string // event.category
	level    int    // the rule's level, for event.severity
	severity string // event.severity when the event carries its own
	subject  string // event.subject when it isn't the event's own
	// deviceName is the device's name when the event has it elsewhere
	// (a help request's host name)
	deviceName string
}

// device writes the device block: the event's device, with what the
// target knows of it, and the custom fields when the target sends them.
func (e *event) device() {
	d := e.ev.Device
	if d == nil || empty(d.ID) {
		return
	}
	l, in := e.l, e.in.Device
	l.str("neodesk.device.id", d.ID)
	l.str("neodesk.device.name", first(d.Name, in.Name, e.deviceName))
	l.str("neodesk.device.os", in.OS)
	l.str("neodesk.device.os_version", in.OSVersion)
	if !l.has("neodesk.device.ip") {
		l.str("neodesk.device.ip", in.IP)
	}
	l.str("neodesk.device.version", in.Version)
	l.str("neodesk.device.wazuh_agent_id", in.WazuhAgentID)
	if in.Known && !empty(e.in.Server.URL) {
		l.str("neodesk.device.link", strings.TrimRight(e.in.Server.URL, "/")+integrations.DeviceLink(d.ID))
	}
	if !e.in.SendFields {
		return
	}
	for k, v := range normalize(e.in.Fields) {
		if !customKey(k) {
			continue
		}
		if s, ok := fieldValue(v); ok {
			l.str("neodesk.device.fields."+k, s)
		}
	}
}

// customKey is the catalogue's form of a custom device field's key
// (devicefields.ValidKey).
func customKey(k string) bool {
	if len(k) == 0 || len(k) > 40 || k[0] < 'a' || k[0] > 'z' {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// fieldValue is a custom field's value as text: text as it is, a number
// as its digits, true and false as yes and no. Lists and objects are left
// out.
func fieldValue(v any) (string, bool) {
	if b, ok := v.(bool); ok {
		return yesNo(b), true
	}
	return text(v)
}

// normalize gives the event's data as JSON gives it back, so a value
// typed at the emit (integrations.AuditData, a []string) reads the same
// as one decoded from the queue: objects as map[string]any, lists as
// []any, numbers as json.Number. A value JSON can't hold is left out.
func normalize(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var x any
		if dec.Decode(&x) == nil {
			out[k] = x
		}
	}
	return out
}

// get reads a value of the data by its path of keys; nil when it isn't
// there.
func (e *event) get(path ...string) any {
	var v any = e.data
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// text reads a value of the data as text; "" when it is none.
func (e *event) text(path ...string) string {
	s, _ := text(e.get(path...))
	return s
}

// clip shortens what goes into an error message.
func clip(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > 64 {
		s = cutUTF8(s, 64) + "…"
	}
	return s
}

func first(s ...string) string {
	for _, x := range s {
		if !empty(x) {
			return x
		}
	}
	return ""
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
