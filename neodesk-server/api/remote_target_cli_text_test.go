package api

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The command-line help for remote targets (ndcli/commands.json, also the
// website's command reference) names only protocols the API accepts.
func TestRemoteTargetCLIHelpNamesOnlyAcceptedProtocols(t *testing.T) {
	raw, err := os.ReadFile("../ndcli/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Name    string `json:"name"`
			Summary string `json:"summary"`
		} `json:"groups"`
		Commands []struct {
			Name        string `json:"name"`
			Summary     string `json:"summary"`
			Description string `json:"description"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, g := range file.Groups {
		if g.Name == "remote-targets" {
			texts = append(texts, g.Summary)
		}
	}
	for _, c := range file.Commands {
		if strings.HasPrefix(c.Name, "remote-targets ") {
			texts = append(texts, c.Summary, c.Description)
		}
	}
	if len(texts) == 0 {
		t.Fatal("commands.json has no remote-targets commands")
	}
	word := regexp.MustCompile(`\b(RDP|VNC|SSH|Telnet|Kubernetes)\b`)
	for _, text := range texts {
		for _, name := range word.FindAllString(text, -1) {
			body := remoteTargetRequest{Name: "t", Protocol: name, Host: "host.example"}
			if err := validateRemoteTargetRequest(&body); err != nil && strings.Contains(err.Error(), "protocol") {
				t.Errorf("CLI help %q names %s, which the API refuses: %v", text, name, err)
			}
		}
	}
}
