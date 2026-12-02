package commercialization

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestPDFLabelsInEveryLanguage: every text of the work reports PDF is in
// every language file the console ships.
func TestPDFLabelsInEveryLanguage(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "static", "files", "lang", "*.json"))
	if err != nil || len(files) < 26 {
		t.Fatalf("%d language files: %v", len(files), err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var texts map[string]any
		if err := json.Unmarshal(raw, &texts); err != nil {
			t.Fatal(err)
		}
		lang := strings.TrimSuffix(filepath.Base(file), ".json")
		lookup := func(key string) string {
			var v any = texts
			for _, part := range strings.Split(key, ".") {
				m, _ := v.(map[string]any)
				v = m[part]
			}
			if s, _ := v.(string); s != "" {
				return s
			}
			t.Errorf("%s lacks %s", lang, key)
			return key
		}
		labels := pdfLabels(lang, lookup)
		v := reflect.ValueOf(labels)
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.Kind() == reflect.String && f.String() == "" && v.Type().Field(i).Name != "Language" {
				t.Errorf("%s: %s is empty", lang, v.Type().Field(i).Name)
			}
		}
		for _, category := range []string{"software", "hardware", "network", "account", "other"} {
			if labels.CategoryName(category) == "" {
				t.Errorf("%s: category %s has no name", lang, category)
			}
		}
		if lang == "de" && (labels.Title != "Arbeitsberichte" || labels.Amount != "Betrag") {
			t.Errorf("de: %q, %q", labels.Title, labels.Amount)
		}
		if labels.RTL != (lang == "ar") {
			t.Errorf("%s: right to left %v", lang, labels.RTL)
		}
	}
}
