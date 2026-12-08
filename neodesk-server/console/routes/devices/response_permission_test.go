package devices

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Every action the API server knows needs a permission on the console: a
// new kind without one would pass with the account's role alone, whatever
// an API token was given.
func TestEveryResponseActionNeedsAPermission(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "db", "response.go"))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)// Kinds of action\.\nconst \((.*?)\n\)`).FindSubmatch(src)
	if block == nil {
		t.Fatal("the kinds of action are not where db/response.go had them")
	}
	kinds := regexp.MustCompile(`Response\w+\s*=\s*"([a-z_]+)"`).FindAllSubmatch(block[1], -1)
	if len(kinds) < 7 {
		t.Fatalf("%d kinds of action read from db/response.go, want at least 7", len(kinds))
	}
	for _, k := range kinds {
		if responsePermission(string(k[1])) == "" {
			t.Errorf("the action %q needs no permission on the console", k[1])
		}
	}
	if responsePermission("isolate") != "device.isolate" || responsePermission("release") != "device.isolate" {
		t.Error("isolate and release need device.isolate")
	}
	if responsePermission("format_disk") != "" {
		t.Error("a name that is no action is left to the API server's refusal")
	}
}
