package wazuh

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// A redirect is never followed: not on the sign-in, which carries the
// password, and not on a call with the token. The address it points to
// gets no request, so no credential goes there.
func TestNoRedirectIsFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, path := range []string{"/security/user/authenticate", "/"} {
			f := newFake(t)
			s := testService(t, nil)
			c := connect(t, s, f)
			f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
				if r.URL.Path == path {
					http.Redirect(w, r, other.URL+"/caught", status)
					return true
				}
				return false
			}
			_, err := clientOf(t, s, c).Info(t.Context())
			var re *RequestError
			if !errors.As(err, &re) || re.Kind != KindRedirect || re.Status != status {
				t.Errorf("%d on %s: %v", status, path, err)
			}
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the redirect's address got %d requests", n)
	}
}

// What Wazuh or its indexer wrote as text never reaches an error: the
// messages are NeoDesk's own, with the HTTP status and Wazuh's number.
func TestUpstreamTextStaysOut(t *testing.T) {
	const leak = "SECRET-from-upstream"
	answers := map[string]struct {
		status int
		body   string
	}{
		"POST /security/user/authenticate": {401, `{"title":"Unauthorized","detail":"` + leak + `"}`},
		"GET /":                            {403, `{"title":"` + leak + `","detail":"` + leak + `","error":4000,"remediation":"` + leak + `"}`},
		"GET /agents": {200, `{"data":{"affected_items":[],"total_affected_items":0,"total_failed_items":1,
			"failed_items":[{"error":{"code":1701,"message":"` + leak + `","remediation":"` + leak + `"},"id":["999"]}]},"message":"` + leak + `","error":1}`},
		"GET /security/users/me/policies":  {500, `{"title":"` + leak + `"}`},
		"GET /_plugins/_security/authinfo": {403, `{"error":{"type":"security_exception","reason":"` + leak + `"},"status":403}`},
		"GET /_cluster/health":             {500, `{"status":"INTERNAL_SERVER_ERROR","message":"` + leak + `"}`},
	}
	var mu sync.Mutex
	f := newFake(t)
	s := testService(t, nil)
	c := connect(t, s, f)
	f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		mu.Lock()
		a, ok := answers[r.Method+" "+r.URL.Path]
		mu.Unlock()
		if !ok {
			return false
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
		return true
	}
	cl := clientOf(t, s, c)
	var errs []error
	errs = append(errs, cl.Login(t.Context()))
	mu.Lock()
	delete(answers, "POST /security/user/authenticate")
	mu.Unlock()
	_, err := cl.Info(t.Context())
	errs = append(errs, err)
	_, err = cl.Agents(t.Context(), AgentQuery{})
	errs = append(errs, err)
	_, err = cl.OwnPermissions(t.Context())
	errs = append(errs, err)
	_, err = cl.IndexerLogin(t.Context())
	errs = append(errs, err)
	_, err = cl.IndexerHealth(t.Context())
	errs = append(errs, err)
	for i, err := range errs {
		if err == nil || strings.Contains(err.Error(), leak) {
			t.Errorf("error %d: %v", i, err)
		}
		var re *RequestError
		if errors.As(err, &re) {
			for _, f := range re.Failed {
				if strings.Contains(f.Message, leak) {
					t.Errorf("failed item %d: %+v", i, f)
				}
			}
		}
	}
	if !strings.Contains(errs[1].Error(), "403 (Wazuh error 4000): Permission denied.") {
		t.Errorf("the 403 says %q", errs[1])
	}
	if !strings.Contains(errs[2].Error(), "Wazuh error 1701") || !strings.Contains(errs[2].Error(), "The agent does not exist.") {
		t.Errorf("the failed agents say %q", errs[2])
	}
	// The stored test result holds none of it either
	res, err := s.Test(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := s.Connection(t.Context(), c.ID)
	if res.OK || strings.Contains(after.LastTest, leak) {
		t.Errorf("stored: %s", after.LastTest)
	}
}

// An answer over the limit is an error that says so, not a cut answer.
func TestAnAnswerTooLargeIsAnError(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	c := connect(t, s, f)
	f.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"data":{"api_version":"4.14.11","hostname":"`+strings.Repeat("a", maxAnswer)+`"},"error":0}`)
			return true
		}
		return false
	}
	_, err := clientOf(t, s, c).Info(t.Context())
	var re *RequestError
	if !errors.As(err, &re) || re.Kind != KindTooLarge || !strings.Contains(err.Error(), "larger than NeoDesk reads") {
		t.Errorf("a large answer: %v", err)
	}
}

// A token belongs to its address, user and password: after the address
// changes the next request signs in at the new one instead of handing it
// the old server's token, and concurrent requests sign in once.
func TestTheTokenStaysWithItsAddress(t *testing.T) {
	first := newFake(t)
	s := testService(t, nil)
	c := connect(t, s, first)
	if _, err := clientOf(t, s, c).Info(t.Context()); err != nil {
		t.Fatal(err)
	}
	second := newFake(t)
	var mu sync.Mutex
	var seen []string
	second.handle = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+strings.SplitN(r.Header.Get("Authorization"), " ", 2)[0])
		mu.Unlock()
		return false
	}
	// The same CA, user and password; only the address changes
	moved, _, err := s.Update(t.Context(), c.ID, Input{APIURL: ptr(second.srv.URL), IndexerURL: ptr(second.srv.URL)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientOf(t, s, moved).Info(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 || seen[0] != "POST /security/user/authenticate Basic" {
		t.Errorf("the new address got first: %v", seen)
	}

	// Many requests at once with no token: one sign-in
	third := newFake(t)
	c3 := connect(t, s, third)
	cl := clientOf(t, s, c3)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cl.OwnPermissions(t.Context())
		}()
	}
	wg.Wait()
	if n := third.count("POST /security/user/authenticate"); n != 1 {
		t.Errorf("%d sign-ins for 8 requests at once", n)
	}

	// A late 401 drops only the token it was given
	key := cl.tokenKey()
	e := s.tokens.entry(key)
	e.mu.Lock()
	e.token = "newer"
	e.mu.Unlock()
	s.tokens.dropToken(key, "older")
	if e.token != "newer" {
		t.Errorf("a 401 for an older token dropped %q", e.token)
	}
}

// Wazuh's "error": 2 is an error unless the caller handles part results,
// as the agent list does.
func TestAPartialAnswerIsAnErrorUnlessAsked(t *testing.T) {
	f := newFake(t)
	s := testService(t, nil)
	c := connect(t, s, f)
	f.routes["GET /security/users/me/policies"] = "agents_partial"
	f.routes["GET /agents"] = "agents_partial"
	cl := clientOf(t, s, c)
	_, err := cl.call(t.Context(), http.MethodGet, "/security/users/me/policies", nil, nil, false)
	var re *RequestError
	if !errors.As(err, &re) || re.Kind != KindPartial || len(re.Failed) != 1 || re.Failed[0].Message != "The agent does not exist." ||
		!strings.Contains(err.Error(), "1 of 2 failed") {
		t.Errorf("a part answer: %v", err)
	}
	page, err := cl.Agents(t.Context(), AgentQuery{})
	if err != nil || !page.Partial {
		t.Errorf("the agents take part answers: %+v %v", page, err)
	}
}
