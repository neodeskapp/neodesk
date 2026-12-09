package alerts

import "testing"

// An alert raised through a connection of the server on an organization's
// device goes out with the organization but without the connection's
// id, name or manager: the organization may not see that connection
// (W94). An organization's own connection, and a server alert of no
// organization, keep them.
func TestAnOrganizationsAlertEventNamesNoServerConnection(t *testing.T) {
	var e Engine
	for _, c := range []struct {
		server bool
		org    string
		named  bool
	}{{true, "acme", false}, {false, "acme", true}, {true, "", true}} {
		a := WazuhAlert{ConnectionID: "wzc_x", ConnectionName: "Server Wazuh", Manager: "wazuh.manager", OrgID: c.org, ServerConnection: c.server, DeviceID: "111111111"}
		ev := e.wazuhEvent(1, Rule{}, "rule", "high", "message", "2026-12-08T10:00:00Z", a)
		w := ev.Data["wazuh"].(map[string]any)
		_, hasID := w["connection_id"]
		_, hasName := w["connection_name"]
		_, hasManager := w["manager"]
		if hasID != c.named || hasName != c.named || hasManager != c.named {
			t.Errorf("server %v, organization %q: id %v, name %v, manager %v, want %v", c.server, c.org, hasID, hasName, hasManager, c.named)
		}
	}
}
