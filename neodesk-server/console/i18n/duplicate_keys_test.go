package i18n

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLanguageFilesNameEachKeyOnce: a key twice in one object of a
// language file reads as its last value, so a string set twice can
// silently differ from the one a translator changed.
func TestLanguageFilesNameEachKeyOnce(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(realLangDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no language files in %s: %v", realLangDir, err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, dup := range duplicateKeys(t, json.NewDecoder(strings.NewReader(string(raw))), "") {
			t.Errorf("%s: %s is there twice", filepath.Base(file), dup)
		}
	}
}

// duplicateKeys reads the next JSON value from dec and returns the dotted
// paths of keys an object of it names more than once.
func duplicateKeys(t *testing.T, dec *json.Decoder, path string) []string {
	t.Helper()
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	var dups []string
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			key, _ := keyTok.(string)
			child := key
			if path != "" {
				child = path + "." + key
			}
			if seen[key] {
				dups = append(dups, child)
			}
			seen[key] = true
			dups = append(dups, duplicateKeys(t, dec, child)...)
		}
	case '[':
		for dec.More() {
			dups = append(dups, duplicateKeys(t, dec, path)...)
		}
	}
	if _, err := dec.Token(); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return dups
}
