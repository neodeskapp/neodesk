package i18n

import "testing"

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
	} {
		if got := englishCopy(c.lang, c.value, c.english); got != c.want {
			t.Errorf("englishCopy(%s, %q, %q) = %v, want %v", c.lang, c.value, c.english, got, c.want)
		}
	}
}
