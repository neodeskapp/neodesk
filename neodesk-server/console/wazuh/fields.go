package wazuh

import (
	"context"
	"errors"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
)

// Device fields a connection keeps (B6). On request a connection makes
// two device fields and writes them after every agent sync, as the
// server: Wazuh agent (a choice: Active, Disconnected, Pending, Never
// connected, No agent) and Wazuh agent version (text). They belong to the
// connection's scope: fields of the server for a connection of the
// server, of the organization for one of an organization. Each carries
// the mark kept_by "wazuh:<connection id>": while the connection keeps
// them, people can't change, delete or write them (devicefields refuses
// with kept), and the fields list tells them apart. With them the
// device groups by field, list columns, alert rules and webhook payloads
// work on Wazuh's agent state without code of their own.
//
// The fields for vulnerabilities, the SCA score and the serial number
// come with the part that reads those (B5); KeptFields lists what this
// part makes, and later parts add their keys to it.
//
// What happens to them:
//
//	sync_agents switched off, or the connection switched off
//	                           the values are cleared; the fields stay
//	                           kept and are written again once it is on
//	an agent unlinked          the device's values follow at once
//	                           (No agent, no version)
//	the connection orphaned    the fields are no longer kept at once
//	                           (people may change or delete them); the
//	                           values stay until the connection is deleted
//	fields released, or the connection deleted
//	                           the values are cleared and the mark taken
//	                           off: the definitions stay until an admin
//	                           deletes them, which is allowed from then on

// Keys of the kept fields.
const (
	FieldAgent        = "wazuh_agent"
	FieldAgentVersion = "wazuh_agent_version"
)

// Choices of the Wazuh agent field, by agent state; NoAgent for a device
// no agent is linked to.
var agentChoices = []struct{ state, label string }{
	{"active", "Active"},
	{"disconnected", "Disconnected"},
	{"pending", "Pending"},
	{"never_connected", "Never connected"},
	{"", "No agent"},
}

// KeptFields are the keys of the fields a connection keeps.
var KeptFields = []string{FieldAgent, FieldAgentVersion}

const keeperPrefix = "wazuh:"

// keeperOf is the kept_by mark of a connection's fields.
func keeperOf(connID string) string { return keeperPrefix + connID }

// ErrFieldsTaken is a field key of the scope that another field has.
var ErrFieldsTaken = errors.New("wazuh: a device field of that key exists")

// ErrNoFields is a service without device fields.
var ErrNoFields = errors.New("wazuh: device fields are not available")

// Keeps reports whether a kept_by mark is a connection's that still keeps
// its fields: the connection exists and its organization does. The
// device fields ask it before refusing a change.
func (s *Service) Keeps(ctx context.Context, keptBy string) bool {
	id, ok := strings.CutPrefix(keptBy, keeperPrefix)
	if !ok {
		return false
	}
	c, err := loadConnection(ctx, s.o.DB, id)
	return err == nil && !s.orgMissing(ctx, c)
}

// FieldsView is what a connection keeps in device fields.
type FieldsView struct {
	ConnectionID string `json:"connection_id"`
	// Kept is true while the connection keeps its fields.
	Kept   bool                  `json:"kept"`
	Fields []*devicefields.Field `json:"fields"`
}

func (s *Service) fieldsOf(ctx context.Context, connID string) ([]*devicefields.Field, error) {
	if s.o.Fields == nil {
		return nil, ErrNoFields
	}
	return s.o.Fields.KeptFields(ctx, keeperOf(connID))
}

// Fields says which device fields a connection keeps.
func (s *Service) Fields(ctx context.Context, connID string) (*FieldsView, error) {
	if _, err := loadConnection(ctx, s.o.DB, connID); err != nil {
		return nil, err
	}
	fields, err := s.fieldsOf(ctx, connID)
	if err != nil {
		return nil, err
	}
	return &FieldsView{ConnectionID: connID, Kept: len(fields) > 0, Fields: fields}, nil
}

// KeepFields makes the connection's device fields, or takes up the ones it
// made before, and writes their values. A field of one of their keys that
// isn't the connection's is ErrFieldsTaken (with the key).
func (s *Service) KeepFields(ctx context.Context, connID string) (*FieldsView, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	if s.o.Fields == nil {
		return nil, ErrNoFields
	}
	have, err := s.fieldsOf(ctx, connID)
	if err != nil {
		return nil, err
	}
	got := map[string]bool{}
	for _, f := range have {
		got[f.Key] = true
	}
	org := ""
	if c.Scope == ScopeOrganization {
		org = c.OrgID
	}
	help := "Kept by the Wazuh connection " + c.Name + ": written after each agent sync, not by hand."
	for _, spec := range []devicefields.Input{agentFieldInput(org, help), versionFieldInput(org, help)} {
		if got[*spec.Key] {
			continue
		}
		if _, err := s.o.Fields.CreateKept(ctx, spec, keeperOf(connID)); err != nil {
			if r := devicefields.IsRefusal(err); r != nil && r.Code == "key_taken" {
				return nil, &fieldsTakenError{key: *spec.Key}
			}
			return nil, err
		}
	}
	if err := s.writeFields(ctx, c); err != nil {
		return nil, err
	}
	return s.Fields(ctx, connID)
}

type fieldsTakenError struct{ key string }

func (e *fieldsTakenError) Error() string { return ErrFieldsTaken.Error() + ": " + e.key }
func (e *fieldsTakenError) Unwrap() error { return ErrFieldsTaken }

// TakenKey is the key of an ErrFieldsTaken, "" for another error.
func TakenKey(err error) string {
	var e *fieldsTakenError
	if errors.As(err, &e) {
		return e.key
	}
	return ""
}

func ptrTo[T any](v T) *T { return &v }

func agentFieldInput(org, help string) devicefields.Input {
	choices := make([]devicefields.ChoiceInput, len(agentChoices))
	for i, c := range agentChoices {
		choices[i] = devicefields.ChoiceInput{Label: c.label}
	}
	return devicefields.Input{OrgID: ptrTo(org), Key: ptrTo(FieldAgent), Label: ptrTo("Wazuh agent"), Type: ptrTo(devicefields.TypeChoice),
		Help: ptrTo(help), Choices: &choices}
}

func versionFieldInput(org, help string) devicefields.Input {
	return devicefields.Input{OrgID: ptrTo(org), Key: ptrTo(FieldAgentVersion), Label: ptrTo("Wazuh agent version"),
		Type: ptrTo(devicefields.TypeText), Help: ptrTo(help)}
}

// ReleaseFields stops keeping a connection's fields: their values are
// cleared and the mark taken off, the definitions stay. It answers how
// many fields were released.
func (s *Service) ReleaseFields(ctx context.Context, connID string) (int, error) {
	if s.o.Fields == nil {
		return 0, ErrNoFields
	}
	return s.o.Fields.Release(ctx, keeperOf(connID))
}

// writeFields writes the kept fields of every device the connection
// sees: its linked agent's state and version, or No agent. Values are
// cleared while the agent sync or the connection is off.
func (s *Service) writeFields(ctx context.Context, c *Connection) error {
	if s.o.Fields == nil {
		return nil
	}
	fields, err := s.fieldsOf(ctx, c.ID)
	if err != nil || len(fields) == 0 {
		return err
	}
	if !c.Enabled || !c.Sync.Agents {
		return s.o.Fields.ClearValues(ctx, fields)
	}
	devices, err := s.visibleDevices(ctx, c)
	if err != nil {
		return err
	}
	linked, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 AND device_id <> ''`, c.ID)
	if err != nil {
		return err
	}
	byDevice := map[string]*AgentRow{}
	for _, a := range linked {
		byDevice[a.DeviceID] = a
	}
	var sets []devicefields.Set
	for _, f := range fields {
		for id := range devices {
			a := byDevice[id]
			var v any
			switch f.Key {
			case FieldAgent:
				state := ""
				if a != nil {
					state = a.Status
					if state == "" {
						state = "unknown"
					}
				}
				for _, ch := range agentChoices {
					if ch.state == state {
						v = ch.label
					}
				}
			case FieldAgentVersion:
				if a != nil {
					v = a.Version
				}
			default:
				continue
			}
			parsed, err := f.Parse(v)
			if err != nil {
				continue
			}
			sets = append(sets, devicefields.Set{Field: f, DeviceID: id, Value: parsed})
		}
	}
	// Devices the connection no longer sees lose the values
	stale, err := s.o.Fields.DevicesWithValues(ctx, fields)
	if err != nil {
		return err
	}
	for _, d := range stale {
		if _, ok := devices[d.DeviceID]; !ok {
			sets = append(sets, devicefields.Set{Field: d.Field, DeviceID: d.DeviceID, Value: devicefields.Parsed{Empty: true}})
		}
	}
	_, err = s.o.Fields.Write(ctx, sets, 0)
	return err
}
