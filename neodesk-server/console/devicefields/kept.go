package devicefields

import (
	"context"
	"net/http"
	"strings"
)

// Fields an integration keeps. A field with a kept_by mark (Field.KeptBy)
// is written by the server for an integration, like the Wazuh agent's
// state that a Wazuh connection keeps. While the integration still keeps
// it (SetKeeper), nobody can change or delete the field or write its
// values by hand: the refusal is kept, with the status 409. Everything
// else works on it as on any field: lists, filters, field groups,
// reports, alert rules and webhooks. Once the integration lets it go
// (Release), its values are gone and the mark with them; the definition
// stays until an admin deletes it.

// SetKeeper sets what says whether an integration still keeps the fields
// of a kept_by mark: a mark of an integration that is gone keeps nothing.
func (s *Service) SetKeeper(keeps func(ctx context.Context, keptBy string) bool) { s.keeps = keeps }

// kept reports whether f is kept by an integration now.
func (s *Service) kept(ctx context.Context, f *Field) bool {
	if f == nil || f.KeptBy == "" {
		return false
	}
	return s.keeps == nil || s.keeps(ctx, f.KeptBy)
}

// Kept reports whether f is kept by an integration now.
func (s *Service) Kept(ctx context.Context, f *Field) bool { return s.kept(ctx, f) }

func keptRefusal(f *Field) *Refusal {
	r := refuse(http.StatusConflict, "kept", "The field %s is kept by an integration: only it writes the field", f.Key)
	r.Key = f.Key
	return r
}

// KeptFields lists the fields of a kept_by mark.
func (s *Service) KeptFields(ctx context.Context, keptBy string) ([]*Field, error) {
	all, err := s.Fields(ctx)
	if err != nil {
		return nil, err
	}
	out := []*Field{}
	for _, f := range all {
		if f.KeptBy == keptBy && keptBy != "" {
			out = append(out, f)
		}
	}
	return out, nil
}

// ClearValues removes every stored value of the fields.
func (s *Service) ClearValues(ctx context.Context, fields []*Field) error {
	for _, f := range fields {
		if _, err := s.db.Exec(ctx, `DELETE FROM device_field_values WHERE field_id = ?`, f.ID); err != nil {
			return err
		}
	}
	return nil
}

// Release lets the fields of a kept_by mark go: their values are removed
// and the mark taken off, the definitions stay. It answers how many
// fields it released.
func (s *Service) Release(ctx context.Context, keptBy string) (int, error) {
	fields, err := s.KeptFields(ctx, keptBy)
	if err != nil {
		return 0, err
	}
	if err := s.ClearValues(ctx, fields); err != nil {
		return 0, err
	}
	for _, f := range fields {
		if _, err := s.db.Exec(ctx, `UPDATE device_field_defs SET kept_by = '', updated_ms = ? WHERE id = ?`, s.nowMS(), f.ID); err != nil {
			return 0, err
		}
	}
	return len(fields), nil
}

// FieldValue is a device that has a stored value of a field.
type FieldValue struct {
	Field    *Field
	DeviceID string
}

// DevicesWithValues lists the devices with a stored value of the fields.
func (s *Service) DevicesWithValues(ctx context.Context, fields []*Field) ([]FieldValue, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	byID := map[int64]*Field{}
	marks := make([]string, 0, len(fields))
	args := make([]any, 0, len(fields))
	for _, f := range fields {
		byID[f.ID] = f
		marks = append(marks, "?")
		args = append(args, f.ID)
	}
	rows, err := s.db.Query(ctx, `SELECT field_id, device_id FROM device_field_values WHERE field_id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FieldValue
	for rows.Next() {
		var id int64
		var dev string
		if err := rows.Scan(&id, &dev); err != nil {
			return nil, err
		}
		out = append(out, FieldValue{Field: byID[id], DeviceID: dev})
	}
	return out, rows.Err()
}
