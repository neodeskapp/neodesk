package i18n

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Two bundles that load the same files hold one copy of their texts, and a
// file that changes under one of them leaves the other's texts as they were.
func TestBundlesShareTheTextsOfEqualFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(code, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, code+".json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("en", `{"_meta":{"name":"English"},"greeting":"Hello","__proto__":{"x":1}}`)
	write("de", `{"greeting":"Hallo"}`)

	first, _ := loaded(t, dir, "en")
	second, _ := loaded(t, dir, "en")
	for _, code := range []string{"en", "de"} {
		a, b := first.Translations(code).(*Object), second.Translations(code).(*Object)
		if a == nil || a != b {
			t.Errorf("%s: the two bundles hold their own copies of the same file", code)
		}
	}
	if got := stringify(first.Translations("en"), ""); got != `{"_meta":{"name":"English"},"greeting":"Hello"}` {
		t.Errorf("the shared texts are %s", got)
	}

	if res := first.Save("de", obj("greeting", "Guten Tag")); !res.Success {
		t.Fatalf("Save: %+v", res)
	}
	if got := first.T("de", "greeting", nil); got != "Guten Tag" {
		t.Errorf("the saving bundle says %q", got)
	}
	if got := second.T("de", "greeting", nil); got != "Hallo" {
		t.Errorf("the other bundle says %q after a save it has not loaded", got)
	}
	if first.Translations("en") != second.Translations("en") {
		t.Error("saving one language gave the other language its own copy")
	}
}

// A file's texts are parsed again once no bundle holds them: the table of
// shared texts keeps nothing alive.
func TestSharedTextsAreFreedWithTheirBundles(t *testing.T) {
	raw := []byte(`{"only":"in TestSharedTextsAreFreedWithTheirBundles"}`)
	key := contentKey(sha256.Sum256(raw))
	held := func() bool {
		parsedFiles.Lock()
		defer parsedFiles.Unlock()
		_, ok := parsedFiles.byContent[key]
		return ok
	}
	func() {
		parsed, err := parseFile(raw)
		if err != nil || !held() {
			t.Fatalf("parseFile: %v, in the table: %v", err, held())
		}
		again, _ := parseFile(raw)
		if again != parsed {
			t.Error("the same bytes were parsed twice while their texts were held")
		}
		runtime.KeepAlive(parsed)
	}()
	for range 20 {
		runtime.GC()
		if !held() {
			return
		}
	}
	t.Error("the table still lists texts no bundle holds")
}
