package wazuh

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// wireCodes are the codes of the answer table in docs/wazuh-agent-job.md
// (the rows of the statuses error, permission_denied and unsupported),
// read from the file so that a code the client's text adds is here
// without being typed twice.
func wireCodes(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../../../docs/wazuh-agent-job.md")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile("`([a-z_]+)`")
	var out []string
	// The answer's table, before the report's section (whose own error
	// row names what the client couldn't read, shown nowhere)
	text, _, _ := strings.Cut(string(raw), "## The report")
	for _, line := range strings.Split(text, "\n") {
		for _, status := range []string{"error", "permission_denied", "unsupported"} {
			if !strings.HasPrefix(line, "| `"+status+"` |") {
				continue
			}
			for i, m := range code.FindAllStringSubmatch(line, -1) {
				// The row's first code is its status; "code" and the
				// actions name the field and the job in the text
				if i == 0 || m[1] == "code" || m[1] == "ensure" || m[1] == "remove" || m[1] == "manage" || m[1] == "upgrade" {
					continue
				}
				out = append(out, m[1])
			}
		}
	}
	if len(out) < 20 {
		t.Fatalf("read %d codes from the wire file: %v", len(out), out)
	}
	return out
}

// Every code the client's text lists is a code the server keeps for the
// device's state and the rollout's list, and the console has words for
// it in English (wazuh_rollout.code_<code>; the language files' own
// tests hold the other languages to the same keys), so nobody reads the
// raw code.
func TestEveryCodeOfTheClientHasWords(t *testing.T) {
	raw, err := os.ReadFile("../static/files/lang/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var en struct {
		Rollout map[string]string `json:"wazuh_rollout"`
		Errors  map[string]string `json:"api_errors"`
	}
	if err := json.Unmarshal(raw, &en); err != nil {
		t.Fatal(err)
	}
	for _, code := range wireCodes(t) {
		if !resultCodes[code] {
			t.Errorf("the server drops the code %s of a device's answer", code)
		}
		if words := en.Rollout["code_"+code]; strings.TrimSpace(words) == "" {
			t.Errorf("the console has no words for %s", code)
		}
	}
	// The refusal without the agents sync, on the API and as a rollout
	// run's error, has words too
	if strings.TrimSpace(en.Errors["wazuh_"+CodeAgentsSyncOff]) == "" || strings.TrimSpace(en.Rollout["error_"+CodeAgentsSyncOff]) == "" {
		t.Errorf("the console has no words for %s", CodeAgentsSyncOff)
	}
	// And a registration NeoDesk is still removing, on the API and in the
	// rollout's list
	if strings.TrimSpace(en.Errors["wazuh_agent_"+CodeRegistrationPending]) == "" || strings.TrimSpace(en.Rollout["code_"+CodeRegistrationPending]) == "" {
		t.Errorf("the console has no words for %s", CodeRegistrationPending)
	}
}
