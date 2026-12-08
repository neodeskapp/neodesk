package i18n

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// A text the language writes like English is not counted as untranslated:
// words with a digit (Base64 used to read as "Base"), email addresses,
// product names such as Mesh Agent. A text that differs from English only
// in letter case is still English and counts.
func TestEnglishCopyNamesAndCase(t *testing.T) {
	for _, c := range []struct {
		lang, value, english string
		want                 bool
	}{
		{"ja", "Base64", "Base64", false},
		{"th", "Linux (x86)", "Linux (x86)", false},
		{"ko", "operator@example.com", "operator@example.com", false},
		{"zh", "Mesh Agent", "Mesh agent", false},
		{"hi", "RHEL, Fedora, Rocky Linux, AlmaLinux", "RHEL, Fedora, Rocky Linux, AlmaLinux", false},
		{"ar", "Windows Server", "Windows Server", false},
		{"ro", "Last Seen", "Last seen", true},
		{"ja", "IP Address", "IP address", true},
		{"ja", "Base64 encoder", "Base64 encoder", true},
		{"de", "Last seen", "Last seen", true},
		{"de", "Status", "Status", false},
		{"zh", "Wazuh", "Wazuh", false},
		{"de", "NeoPBX", "NeoPBX", false},
		{"fr", "Companion", "Companion", false},
		{"de", "Cluster {cluster}", "Cluster {cluster}", false},
		{"de", "Indexer", "Indexer", false},
		{"de", "Sending events to Wazuh", "Sending events to Wazuh", true},
		{"cs", "Wazuh manager", "Wazuh manager", false},
		{"vi", "Wazuh manager", "Wazuh manager", false},
		{"th", "Wazuh manager", "Wazuh manager", true},
	} {
		if got := englishCopy(c.lang, c.value, c.english); got != c.want {
			t.Errorf("englishCopy(%s, %q, %q) = %v, want %v", c.lang, c.value, c.english, got, c.want)
		}
	}
}

// Every text of every shipped language file is translated, by the rule of
// Settings, Translations (#638): a new string that goes into a language
// file in English marks the language Incomplete there. The repository's
// i18n-check only reports English copies, so this is the check that stops
// them. A language that writes a word as English does goes into
// sameInLanguage.
func TestShippedLanguagesHaveNoEnglishCopies(t *testing.T) {
	h := &Handlers{Bundle: &Bundle{Dir: realLangDir}, Logf: func(string, ...any) {}}
	files, err := filepath.Glob(filepath.Join(realLangDir, "*.json"))
	if err != nil || len(files) < 2 {
		t.Fatalf("language files in %s: %v %v", realLangDir, files, err)
	}
	for _, f := range files {
		code := strings.TrimSuffix(filepath.Base(f), ".json")
		answer, status := h.panelMissing(code)
		if status != http.StatusOK {
			t.Fatalf("%s: status %d", code, status)
		}
		for _, u := range list(answer, "untranslated") {
			t.Errorf("%s.json: %s is still the English text %q", code, str(u, "key"), str(u, "en_value"))
		}
	}
}
