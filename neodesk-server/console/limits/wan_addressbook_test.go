package limits

import (
	"net/http"
	"testing"
	"time"
)

// The apps edit shared address books entry by entry (#407): the client
// API port lets those paths through with their method and a body up to
// 64 KB, and keeps refusing other methods.
func TestClientAPIPassesTheAddressBookEntryAPI(t *testing.T) {
	h := wanHandler(WANOptions{}, nil)
	guid := "0b6f8a5e-2c1d-4a8e-9f00-3d2b1c4e5f60"
	for _, c := range []struct {
		method, path string
		body         int
		want         int
	}{
		{"POST", "/api/ab/settings", 0, http.StatusOK},
		{"POST", "/api/ab/shared/profiles?current=1&pageSize=100", 0, http.StatusOK},
		{"POST", "/api/ab/peers?current=1&pageSize=100&ab=" + guid, 0, http.StatusOK},
		{"POST", "/api/ab/tags/" + guid, 0, http.StatusOK},
		{"POST", "/api/ab/peer/add/" + guid, 20000, http.StatusOK},
		{"PUT", "/api/ab/peer/update/" + guid, 20000, http.StatusOK},
		{"DELETE", "/api/ab/peer/" + guid, 100, http.StatusOK},
		{"POST", "/api/ab/tag/add/" + guid, 100, http.StatusOK},
		{"PUT", "/api/ab/tag/rename/" + guid, 100, http.StatusOK},
		{"PUT", "/api/ab/tag/update/" + guid, 100, http.StatusOK},
		{"DELETE", "/api/ab/tag/" + guid, 100, http.StatusOK},
		{"GET", "/api/ab/peer/add/" + guid, -1, http.StatusMethodNotAllowed},
		{"DELETE", "/api/ab/peer/update/" + guid, -1, http.StatusMethodNotAllowed},
		{"GET", "/api/ab/shared/profiles", -1, http.StatusMethodNotAllowed},
		{"POST", "/api/ab/peer/add/" + guid, 70000, http.StatusRequestEntityTooLarge},
		{"POST", "/api/ab/peer/add/not/a/guid", 10, http.StatusNotFound},
	} {
		r := wanRequest(c.method, c.path, c.body)
		r.Header.Set("Content-Type", "application/json")
		if got := hit(h, r).Code; got != c.want {
			t.Errorf("%s %s with %d bytes: %d, want %d", c.method, c.path, c.body, got, c.want)
		}
	}
}

// An app adding 100 computers to a book sends 100 requests: they count
// against a budget of their own, 600 a minute, and leave the app's other
// calls their 60.
func TestClientAPICountsTheAddressBookEntryAPIApart(t *testing.T) {
	now := time.UnixMilli(1_750_000_000_000)
	h := wanHandler(WANOptions{Now: func() time.Time { return now }}, nil)
	call := func(method, path string) int {
		r := wanRequest(method, path, 20)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer app-token")
		return hit(h, r).Code
	}
	add := "/api/ab/peer/add/0b6f8a5e-2c1d-4a8e-9f00-3d2b1c4e5f60"
	for i := 1; i <= 600; i++ {
		if code := call("POST", add); code != http.StatusOK {
			t.Fatalf("entry call %d: %d, want 200", i, code)
		}
	}
	if code := call("POST", add); code != http.StatusTooManyRequests {
		t.Errorf("entry call 601: %d, want 429", code)
	}
	if code := call("GET", "/api/currentUser"); code != http.StatusOK {
		t.Errorf("another call of the same app after 600 entry calls: %d, want 200", code)
	}
}
