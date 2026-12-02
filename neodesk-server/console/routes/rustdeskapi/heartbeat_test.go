package rustdeskapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The heartbeat answers modified_at as stock RustDesk clients read it: a
// whole number of milliseconds, the cursor the client sends back. Text
// there was the console's own form, which the client cannot read.
func TestHeartbeatModifiedAtIsMilliseconds(t *testing.T) {
	h, _ := directConsole(t, http.NotFoundHandler())
	for name, body := range map[string]string{
		"unknown device": `{"id":"900100009","uuid":"u-9","modified_at":0}`,
		"no id":          `{"modified_at":0}`,
	} {
		got := post(h, "/api/heartbeat", []byte(body))
		var answer map[string]any
		if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
			t.Fatalf("%s: %d %s", name, got.Code, got.Body)
		}
		ms, ok := answer["modified_at"].(float64)
		if !ok || ms != float64(int64(ms)) || ms < 1e12 {
			t.Errorf("%s: modified_at is %#v, want whole milliseconds", name, answer["modified_at"])
		}
	}
}
