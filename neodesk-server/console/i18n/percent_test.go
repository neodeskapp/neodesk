package i18n

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// typedPercent finds a percent sign typed next to a number or a
// placeholder, glued or after a space: "{pct} %", "{pct}%", "%{pct}",
// "80 %". Such a text writes the percent the same for every reader; it
// takes the value from formatPercent instead ("{pct}" gets "80%" in
// English, "80 %" in German, "%80" in Turkish).
var typedPercent = regexp.MustCompile(`(?:\}|\d)[\s\x{00A0}\x{202F}]?[%\x{FF05}]|[%\x{FF05}][\s\x{00A0}\x{202F}]?(?:\{|\d)`)

// percentAllowed lists texts that may keep a typed percent sign, by file
// and key, with the reason. Empty: no text needs one.
var percentAllowed = map[string]string{}

func TestNoTypedPercentInTexts(t *testing.T) {
	entries, err := os.ReadDir(realLangDir)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		for key, text := range langTexts(t, e.Name()) {
			if _, ok := percentAllowed[e.Name()+" "+key]; ok {
				continue
			}
			if typedPercent.MatchString(text) {
				found = append(found, e.Name()+" "+key+": "+text)
			}
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("%d texts type a percent sign next to a number; pass the value through formatPercent and leave the sign out:\n%s",
			len(found), strings.Join(found, "\n"))
	}
}
