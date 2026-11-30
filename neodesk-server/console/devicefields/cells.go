package devicefields

import "context"

// Cell is the value of a field on a device in its stored form, with the
// field it is a value of: Field.Value gives it as JSON, Field.Text as
// text.
type Cell struct {
	Field  *Field
	Stored string
}

// Cells are the values of fields on devices, by device and then key: the
// stored value, else the field's default. A field of an organization only
// has values on that organization's devices, so of several fields with one
// key (of different organizations) a device has the value of at most one.
// Empty values are left out. The caller passes the fields the viewer sees
// (Visible).
func (s *Service) Cells(ctx context.Context, fields []*Field, deviceIDs []string) (map[string]map[string]Cell, error) {
	out := make(map[string]map[string]Cell, len(deviceIDs))
	if len(fields) == 0 || len(deviceIDs) == 0 {
		return out, nil
	}
	stored, err := s.StoredValues(ctx, fields, deviceIDs)
	if err != nil {
		return nil, err
	}
	var orgs map[string]map[string]bool
	if hasOrgFields(fields) {
		orgs = DeviceOrgs(ctx, s.db, deviceIDs)
	}
	for _, id := range deviceIDs {
		row := stored[id]
		for _, f := range fields {
			if !applies(f, orgs[id]) {
				continue
			}
			value := f.stored
			if sv, ok := row[f.ID]; ok {
				value = sv.Value
			}
			if f.Value(value) == nil {
				continue
			}
			m := out[id]
			if m == nil {
				m = map[string]Cell{}
				out[id] = m
			}
			m[f.Key] = Cell{Field: f, Stored: value}
		}
	}
	return out, nil
}

// ForDevice is the field with the key among fields that applies to a
// device in the organizations orgs, nil for none: fields of several
// organizations can share a key, and a device has one of them at most.
func ForDevice(fields []*Field, key string, orgs map[string]bool) *Field {
	for _, f := range fields {
		if f.Key == key && applies(f, orgs) {
			return f
		}
	}
	return nil
}
