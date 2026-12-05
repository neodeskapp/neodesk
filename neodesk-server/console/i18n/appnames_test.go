package i18n

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// langTexts reads one of the console's language files as key to text.
func langTexts(t *testing.T, file string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(realLangDir, file))
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, inner := range x {
				walk(prefix+k+".", inner)
			}
		case string:
			texts[strings.TrimSuffix(prefix, ".")] = x
		}
	}
	walk("", tree)
	return texts
}

// oldAppName finds the names the apps had before they became NeoDesk
// Desktop, NeoDesk Companion and NeoDesk Viewer. "Web remote" with a small
// r is the name of the action that connects from the browser.
var oldAppName = regexp.MustCompile(`(?i:desktop[- ]clients?\b|desktop app\b|support[- ]agent|support (?:app|client)\b|receiver|neodesk app\b|web remote client|rdclient)|Web Remote`)

// otherMeaning lists the English texts that match oldAppName and mean
// something else.
var otherMeaning = map[string]string{
	"auth.pro_only_account": "RustDesk's desktop client",
	"users.role_hint":       "RustDesk's desktop client API",
	"users.role_desc_pro":   "RustDesk's desktop client",
	// the server that takes a syslog target's messages
	"auditforward.ca_pem_hint":          "a syslog receiver",
	"auditforward.error_host_empty":     "a syslog receiver",
	"auditforward.framing_hint":         "a syslog receiver",
	"auditforward.header_hint":          "a syslog receiver",
	"auditforward.host_hint":            "a syslog receiver",
	"auditforward.state_off_gone":       "a syslog receiver",
	"auditforward.test_ok_udp":          "a syslog receiver",
	"auditforward.tls_server_name_hint": "a syslog receiver",
}

// The English texts of the console name the apps NeoDesk Desktop, NeoDesk
// Companion and NeoDesk Viewer, and the sign-in slide about the platforms
// names the apps instead of "agents".
func TestEnglishTextsNameTheApps(t *testing.T) {
	en := langTexts(t, "en.json")
	var bad []string
	for key, text := range en {
		if oldAppName.MatchString(text) && otherMeaning[key] == "" {
			bad = append(bad, key+": "+text)
		}
	}
	for key := range otherMeaning {
		if !oldAppName.MatchString(en[key]) {
			bad = append(bad, key+": listed in otherMeaning, but holds no old name any more")
		}
	}
	if slide := en["login_promo.slides.platforms.body"]; strings.Contains(strings.ToLower(slide), "agent") {
		bad = append(bad, "login_promo.slides.platforms.body: "+slide)
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("%d English texts carry an old app name:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
}

// Product names are not translated: where the English text says NeoDesk
// Desktop, NeoDesk Companion or NeoDesk Viewer, every language says
// Desktop, Companion or Viewer too (German shortens to "der Companion").
// The Companion's download page is "Download page" in English, so no
// language calls it the agent's.
func TestEveryLanguageKeepsTheProductNames(t *testing.T) {
	en := langTexts(t, "en.json")
	files, err := filepath.Glob(filepath.Join(realLangDir, "*.json"))
	if err != nil || len(files) < 26 {
		t.Fatalf("language files: %d, %v", len(files), err)
	}
	var bad []string
	for _, path := range files {
		file := filepath.Base(path)
		if file == "en.json" {
			continue
		}
		texts := langTexts(t, file)
		for key, english := range en {
			text, ok := texts[key]
			if !ok {
				continue
			}
			for _, name := range []string{"Desktop", "Companion", "Viewer"} {
				if strings.Contains(english, "NeoDesk "+name) && !strings.Contains(text, name) {
					bad = append(bad, file+" "+key+": no "+name+" in: "+text)
				}
			}
		}
		if title := texts["branding.companion_page_title"]; strings.Contains(strings.ToLower(title), "agent") {
			bad = append(bad, file+" branding.companion_page_title: "+title)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("%d texts lost a product name:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
}
