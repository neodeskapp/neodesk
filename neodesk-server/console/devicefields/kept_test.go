package devicefields_test

import (
	"context"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A field an integration keeps can't be preset on an enrollment token,
// and a preset made before it was kept is skipped when a device joins:
// the integration is the only writer.
func TestPresetsNeverWriteAKeptField(t *testing.T) {
	each(t, func(t *testing.T, s *devicefields.Service, db *store.DB) {
		ctx := context.Background()
		s.SetKeeper(func(context.Context, string) bool { return true })
		text, choice := "text", "choice"
		state, err := s.Create(ctx, devicefields.Input{Key: ptrS("agent_state"), Label: ptrS("Agent"), Type: &choice,
			Choices: &[]devicefields.ChoiceInput{{Label: "Active"}, {Label: "Gone"}}})
		if err != nil {
			t.Fatal(err)
		}
		other, err := s.Create(ctx, devicefields.Input{Key: ptrS("note"), Label: ptrS("Note"), Type: &text})
		if err != nil {
			t.Fatal(err)
		}
		// Presets made while nobody kept the field
		checked, err := s.CheckPresets(ctx, devicefields.System, "", map[string]any{"agent_state": "Active", "note": "hello"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetPresets(ctx, 7, "", checked); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `UPDATE device_field_defs SET kept_by = 'wazuh:x' WHERE id = ?`, state.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CheckPresets(ctx, devicefields.System, "", map[string]any{"agent_state": "Gone"}); devicefields.IsRefusal(err) == nil ||
			devicefields.IsRefusal(err).Code != "kept" {
			t.Errorf("a kept field was preset: %v", err)
		}
		changed, err := s.ApplyPresets(ctx, 7, "dev-1", "")
		if err != nil {
			t.Fatal(err)
		}
		if len(changed) != 1 || changed[0].Field.ID != other.ID {
			t.Errorf("applied: %+v", changed)
		}
		if n, _ := s.CountValues(ctx, state.ID); n != 0 {
			t.Errorf("a preset wrote the kept field: %d values", n)
		}
	})
}

func ptrS(s string) *string { return &s }
