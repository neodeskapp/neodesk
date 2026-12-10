package serverattestation

import (
	"net/http"
	"testing"
)

// A second start while a test runs is refused with 409, and the state
// shows the test from its start; an abort then reaches it. No test runs
// here: nothing serves the service, so the started test waits.
func TestRunIsRefusedWhileOneRuns(t *testing.T) {
	var logs []logged
	h := testHandlers(newFakeSettings(), "NeoDesk", nil, false, &logs)
	if got := call(h.run, http.MethodPost, "{}"); got.Status != http.StatusOK || got.Body != `{"success":true,"started":true}` {
		t.Fatalf("first run = %d %s", got.Status, got.Body)
	}
	if got := call(h.run, http.MethodPost, "{}"); got.Status != http.StatusConflict || got.Body != `{"success":false,"error":"Benchmark already running"}` {
		t.Errorf("second run = %d %s", got.Status, got.Body)
	}
	if got := call(h.status, http.MethodGet, ""); got.Body != `{"success":true,"running":true,"phase":"baseline","progress":null,"last_result":null}` {
		t.Errorf("status = %s", got.Body)
	}
	if got := call(h.abort, http.MethodPost, "{}"); got.Body != `{"success":true,"aborted":true}` {
		t.Errorf("abort = %s", got.Body)
	}
	if got := call(h.abort, http.MethodPost, "{}"); got.Body != `{"success":true,"aborted":true}` {
		t.Errorf("second abort = %s", got.Body)
	}
}

// Starting a capacity test and stopping it write audit entries; a start
// that is refused and a stop with no test running write none.
func TestRunAndAbortAreAudited(t *testing.T) {
	var logs []logged
	h := testHandlers(newFakeSettings(), "NeoDesk", nil, false, &logs)
	if got := call(h.abort, http.MethodPost, "{}"); got.Body != `{"success":true,"aborted":false}` {
		t.Fatalf("abort without a test = %s", got.Body)
	}
	call(h.run, http.MethodPost, "{}")
	call(h.run, http.MethodPost, "{}")
	call(h.abort, http.MethodPost, "{}")
	want := []logged{{"server_attestation_started", "Started the capacity test"}, {"server_attestation_aborted", "Stopped the capacity test"}}
	if len(logs) != len(want) || logs[0] != want[0] || logs[1] != want[1] {
		t.Errorf("audit = %+v, want %+v", logs, want)
	}
}
