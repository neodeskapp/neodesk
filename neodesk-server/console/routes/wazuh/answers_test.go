package wazuh_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// answersDir holds answers of the Wazuh routes in the contract's golden
// form ({request, answers}) for routes the contract suite can't reach with
// data (imported alerts need a Wazuh): console/contract's
// TestGoldenAnswersFollowTheirSchema checks them against openapi.json too.
// UPDATE_GOLDEN=1 writes them.
const answersDir = "testdata/answers"

var volatileKey = regexp.MustCompile(`(_at|_id|_version|_ms)$`)

// recordAnswer compares a 200 answer with its recording, after
// fixing what changes from run to run: times, ids and versions.
func recordAnswer(t *testing.T, name, method, path, body string) {
	t.Helper()
	var answer any
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var fix func(v any) any
	fix = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if s, ok := val.(string); ok && s != "" && volatileKey.MatchString(k) && k != "device_id" && k != "agent_id" && k != "rule_id" {
					x[k] = "<" + strings.TrimLeft(volatileKey.FindString(k), "_") + ">"
					continue
				}
				x[k] = fix(val)
			}
		case []any:
			for i := range x {
				x[i] = fix(x[i])
			}
		}
		return v
	}
	got := map[string]any{"request": map[string]any{"method": method, "path": path},
		"answers": []any{map[string]any{"status": 200, "body": map[string]any{"kind": "json", "json": fix(answer)}}}}
	file := filepath.Join(answersDir, name+".json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		var raw bytes.Buffer
		enc := json.NewEncoder(&raw)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(got); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(answersDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var want, have any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(got)
	_ = json.Unmarshal(again, &have)
	if !reflect.DeepEqual(have, want) {
		t.Errorf("%s differs from %s:\n%s", name, file, again)
	}
}
