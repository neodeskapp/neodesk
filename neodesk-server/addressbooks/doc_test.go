package addressbooks

import (
	"errors"
	"strings"
	"testing"
)

// The apps tell their books apart by name and call their own one "My
// address book" (or "Legacy address book"), so a shared book may not
// take those names.
func TestCheckNameRefusesTheAppsOwnBookNames(t *testing.T) {
	for _, name := range []string{"", "   ", "my address book", "Legacy Address Book", strings.Repeat("x", MaxNameLen+1), "a\nb"} {
		if _, err := CheckName(name); !errors.Is(err, ErrInvalidName) {
			t.Errorf("CheckName(%q): %v, want ErrInvalidName", name, err)
		}
	}
	if got, err := CheckName("  Front desk  "); err != nil || got != "Front desk" {
		t.Errorf("CheckName of a good name: %q %v", got, err)
	}
}

func TestPersonalGUIDIsStablePerAccount(t *testing.T) {
	a, b := PersonalGUID("alice"), PersonalGUID("bob")
	if a != PersonalGUID("alice") || a == b || len(a) != 36 {
		t.Errorf("PersonalGUID: alice %q, bob %q", a, b)
	}
}

// An entry keeps the fields a book stores and drops what else an app
// sends; a change of nil removes a field.
func TestEntriesKeepTheirFields(t *testing.T) {
	d := Parse(`{"peers":[],"tags":[]}`)
	if err := d.AddPeer(map[string]any{"id": " 123 ", "alias": "PC", "tags": []any{"a", "a", " "}, "evil": "x", SealedKey: map[string]any{"nonce": "n"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddPeer(map[string]any{"id": "123"}); !errors.Is(err, ErrEntryExists) {
		t.Errorf("second entry with the same ID: %v", err)
	}
	if err := d.AddPeer(map[string]any{"id": "456", "alias": 5}); !errors.Is(err, ErrInvalidEntry) {
		t.Errorf("entry with a number as alias: %v", err)
	}
	if err := d.UpdatePeer(map[string]any{"id": "123", SealedKey: nil, "note": "n"}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdatePeer(map[string]any{"id": "999", "note": "n"}); !errors.Is(err, ErrNoEntry) {
		t.Errorf("change of a missing entry: %v", err)
	}
	p := d.Peers()
	if len(p) != 1 || p[0]["id"] != "123" || p[0]["alias"] != "PC" || p[0]["note"] != "n" || p[0]["evil"] != nil || p[0][SealedKey] != nil {
		t.Errorf("entries %+v", p)
	}
	if tags, _ := p[0]["tags"].([]any); len(tags) != 1 || tags[0] != "a" {
		t.Errorf("tags of the entry %+v, want one a", p[0]["tags"])
	}
}
