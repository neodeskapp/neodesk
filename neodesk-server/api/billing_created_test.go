package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// A new package and a new contract are answered with the times they were
// made, not an unset time.
func TestBillingCreateAnswersTheTimesItWrote(t *testing.T) {
	srv, _ := newInternalServer(t, nil)
	before := time.Now().Add(-2 * time.Second)
	for _, c := range []struct{ path, body string }{
		{"/api/billing/packages", `{"id":"p-created","name":"Support","included_minutes":60,"currency":"EUR"}`},
		{"/api/billing/contracts", `{"id":"c-created","target_type":"device","target_key":"DEV1","package_id":"p-created"}`},
	} {
		status, body := asConsole(t, srv, http.MethodPost, c.path, c.body)
		var answer struct {
			CreatedAt *time.Time `json:"created_at"`
			UpdatedAt *time.Time `json:"updated_at"`
		}
		if err := json.Unmarshal([]byte(body), &answer); err != nil || status != http.StatusCreated {
			t.Fatalf("POST %s: %d %s (%v)", c.path, status, body, err)
		}
		for name, at := range map[string]*time.Time{"created_at": answer.CreatedAt, "updated_at": answer.UpdatedAt} {
			if at == nil || at.Before(before) || at.After(time.Now().Add(time.Second)) {
				t.Errorf("POST %s: %s is %v, want the time of the request: %s", c.path, name, at, body)
			}
		}
	}
}
