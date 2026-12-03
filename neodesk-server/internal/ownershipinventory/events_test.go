package ownershipinventory

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestEventInventory(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "events", "bus.go"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`(?m)^\s*\w+\s+EventType\s*=\s*"([^"]+)"`)
	var names []string
	for _, match := range pattern.FindAllStringSubmatch(string(source), -1) {
		names = append(names, match[1])
	}
	Check(t, "event", names)
}
