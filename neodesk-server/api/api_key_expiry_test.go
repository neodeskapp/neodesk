package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"
)

// TestAPIKeyExpiryIsWrittenInUTC: a key's expiry is written in UTC, the zone
// the credential check reads it in, so outside UTC a key ends when it should
// (RV70).
func TestAPIKeyExpiryIsWrittenInUTC(t *testing.T) {
	prev := time.Local
	time.Local = time.FixedZone("UTC+2", 2*60*60)
	t.Cleanup(func() { time.Local = prev })

	srv, _ := newInternalServer(t, nil)
	status, body := asConsole(t, srv, http.MethodPost, "/api/keys", `{"name":"expiring","role":"viewer","expires_in_days":1}`)
	var key struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &key); status != http.StatusCreated || err != nil {
		t.Fatalf("create a key: %d %s", status, body)
	}
	exp, err := time.Parse(time.RFC3339, key.ExpiresAt)
	if err != nil {
		t.Fatalf("expires_at %q: %v", key.ExpiresAt, err)
	}
	if off := exp.Sub(time.Now().Add(24 * time.Hour)); off < -time.Minute || off > time.Minute {
		t.Errorf("a key for one day expires at %s, %s away from now plus a day", key.ExpiresAt, off)
	}
}

// TestAPIKeyListAnswersUnsetTimesAsNull: the list of API keys gives a key
// without an expiry and never used expires_at and last_used as null, and
// its times as API times.
func TestAPIKeyListAnswersUnsetTimesAsNull(t *testing.T) {
	srv, _ := newInternalServer(t, nil)
	if status, body := asConsole(t, srv, http.MethodPost, "/api/keys", `{"name":"forever","role":"viewer"}`); status != http.StatusCreated {
		t.Fatalf("create a key: %d %s", status, body)
	}
	status, body := asConsole(t, srv, http.MethodGet, "/api/keys", "")
	var keys []map[string]any
	if err := json.Unmarshal([]byte(body), &keys); status != http.StatusOK || err != nil || len(keys) == 0 {
		t.Fatalf("list the keys: %d %s", status, body)
	}
	apiTime := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
	for _, key := range keys {
		if key["name"] != "forever" {
			continue
		}
		for _, name := range []string{"expires_at", "last_used"} {
			if v, ok := key[name]; !ok || v != nil {
				t.Errorf("%s is %#v (there: %v), want null", name, v, ok)
			}
		}
		if created, _ := key["created_at"].(string); !apiTime.MatchString(created) {
			t.Errorf("created_at is %#v, want an API time", key["created_at"])
		}
		return
	}
	t.Fatalf("the new key is not in the list: %s", body)
}
