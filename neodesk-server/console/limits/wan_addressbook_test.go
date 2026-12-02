package limits

import (
	"net/http"
	"testing"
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
