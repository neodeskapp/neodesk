package wazuh

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

// The manager's commands and a run, against answers recorded from a
// Wazuh 4.14.11 manager with an agent: the run names the executable with
// "!" (by its name Wazuh answers 1652 for a command no <active-response>
// block enables), carries the alert's field, and a failed item is an
// error in NeoDesk's words.
func TestActiveResponseAgainstRecordedAnswers(t *testing.T) {
	s := testService(t, nil)
	w := newFake(t)
	var sent map[string]any
	answer := "ar_run"
	w.handle = func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/manager/configuration" && r.URL.Query().Get("section") == "command":
			w.reply(rw, load(t, "ar_commands"))
		case r.Method == http.MethodPut && r.URL.Path == "/active-response":
			if r.URL.Query().Get("agents_list") == "" {
				t.Errorf("no agent named: %s", r.URL.RawQuery)
			}
			_ = json.Unmarshal(body, &sent)
			w.reply(rw, load(t, answer))
		default:
			return false
		}
		return true
	}
	cl := clientOf(t, s, connect(t, s, w))
	cmds, err := cl.ActiveResponseCommands(t.Context())
	if err != nil || len(cmds) != 7 || cmds[0].Name != "disable-account" {
		t.Fatalf("commands %+v %v", cmds, err)
	}
	exec := map[string]string{}
	for _, c := range cmds {
		exec[c.Name] = c.Executable
	}
	if exec["win_route-null"] != "route-null.exe" || exec["firewall-drop"] != "firewall-drop" {
		t.Fatalf("executables %v", exec)
	}
	if err := cl.RunActiveResponse(t.Context(), "001", "firewall-drop", map[string]string{"srcip": "192.0.2.1"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	alert, _ := sent["alert"].(map[string]any)
	data, _ := alert["data"].(map[string]any)
	if sent["command"] != "!firewall-drop" || data["srcip"] != "192.0.2.1" {
		t.Fatalf("sent %v", sent)
	}
	for name, code := range map[string]int{"ar_run_undefined": 1652, "ar_run_unknown_agent": 1701} {
		answer = name
		err := cl.RunActiveResponse(t.Context(), "001", "firewall-drop", map[string]string{"srcip": "192.0.2.1"})
		var re *RequestError
		if !errors.As(err, &re) || re.Code != code {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The manager's own agent and a command of another form are never sent
	for _, c := range []struct{ agent, exec string }{{"000", "firewall-drop"}, {"001", "../bin/sh"}, {"001", "!firewall-drop"}} {
		if err := cl.RunActiveResponse(t.Context(), c.agent, c.exec, nil); err == nil {
			t.Errorf("%v was sent", c)
		}
	}
}

// Wazuh 5 removed the active response API: the capability says so there.
func TestActiveResponseEndsWithWazuh5(t *testing.T) {
	cl := &v4{}
	for _, c := range []struct {
		v    Version
		want bool
	}{{V(4, 10, 5), true}, {V(4, 14, 11), true}, {V(5, 0, 0), false}} {
		for _, cp := range cl.Capabilities(c.v) {
			if cp.ID == "active_response" && (cp.Available != c.want || (!c.want && cp.Reason == "")) {
				t.Errorf("%s: %+v", c.v, cp)
			}
		}
	}
}
