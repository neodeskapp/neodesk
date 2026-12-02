package i18n

import (
	"os"
	"path/filepath"
	"testing"
)

// The Languages page's list says which way each language is written, from
// the same sources as the console itself: the table of known languages,
// and the file's own meta ("direction": "rtl", or the older "rtl": true).
func TestLanguageListSaysArabicIsRightToLeft(t *testing.T) {
	b, _ := loaded(t, copyDir(t, realLangDir), "en")
	h := &Handlers{Bundle: b, Logf: func(string, ...any) {}}
	languages, _, err := h.panelLanguages()
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, l := range languages {
		code := str(l, "code")
		rtl, _ := l.(*Object).Get("rtl")
		if want := code == "ar"; rtl != want {
			t.Errorf("%s: rtl is %v in the list, want %v", code, rtl, want)
		}
		if b.Meta(code) != nil {
			if meta, _ := b.Meta(code).Get("rtl"); meta != rtl {
				t.Errorf("%s: the console says rtl %v, the list %v", code, meta, rtl)
			}
		}
		seen++
	}
	if seen < 26 {
		t.Fatalf("the list has %d languages, want the 26 shipped ones", seen)
	}
}

// A file's meta decides over the table, in either spelling.
func TestLanguageFileDirectionWins(t *testing.T) {
	for _, c := range []struct {
		code, meta string
		want       bool
	}{
		{"de", `{"direction": "rtl"}`, true},
		{"de", `{"rtl": true}`, true},
		{"ar", `{"direction": "ltr"}`, false},
		{"ar", `{"rtl": false}`, false},
		{"ar", `{}`, true},
		{"de", `{}`, false},
	} {
		dir := t.TempDir()
		for name, body := range map[string]string{"en.json": `{"a": "A"}`, c.code + ".json": `{"meta": ` + c.meta + `, "a": "B"}`} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		b, _ := loaded(t, dir, "en")
		if got, _ := b.Meta(c.code).Get("rtl"); got != c.want {
			t.Errorf("%s with meta %s: the console says rtl %v, want %v", c.code, c.meta, got, c.want)
		}
		h := &Handlers{Bundle: b, Logf: func(string, ...any) {}}
		languages, _, err := h.panelLanguages()
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range languages {
			if str(l, "code") != c.code {
				continue
			}
			if got, _ := l.(*Object).Get("rtl"); got != c.want {
				t.Errorf("%s with meta %s: the list says rtl %v, want %v", c.code, c.meta, got, c.want)
			}
		}
	}
}
