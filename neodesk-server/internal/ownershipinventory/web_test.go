package ownershipinventory

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWebPageInventory(t *testing.T) {
	root := filepath.Join("..", "..", "..", "web-ui", "src", "routes")
	var pages []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Name() != "+page.svelte" && entry.Name() != "+server.ts" && entry.Name() != "+server.js" {
			return nil
		}
		route, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		pages = append(pages, filepath.ToSlash(route))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, page := range pages {
		pages[i] = strings.TrimSuffix(page, "/+page.svelte")
	}
	Check(t, "web-page", pages)
}

func TestWebRedirectInventory(t *testing.T) {
	path := filepath.Join("..", "..", "..", "web-ui", "src", "lib", "redirects.ts")
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`(?s)\bfrom:\s*['"]([^'"]+)['"](.*?)\bto:\s*['"]([^'"]+)['"]`)
	var redirects []string
	for _, entry := range pattern.FindAllStringSubmatch(string(source), -1) {
		from := entry[1]
		if conditions := strings.Join(strings.Fields(strings.Trim(entry[2], ", \t\r\n")), " "); conditions != "" {
			from += " [" + conditions + "]"
		}
		redirects = append(redirects, from+" -> "+entry[3])
	}
	Check(t, "web-redirect", redirects)
}
