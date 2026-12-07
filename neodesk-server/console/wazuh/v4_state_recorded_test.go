package wazuh

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestStateListsReadRecordedWazuhDocuments(t *testing.T) {
	s := testService(t, nil)
	w := newFake(t)
	w.routes[vulnerabilitySearch] = "state_recorded_vulnerability"
	var inventories map[string]json.RawMessage
	// These are projected _search answers from a Wazuh 4.14.11 Linux
	// agent. Agent names and the device MAC were replaced in the recording.
	if err := json.Unmarshal(load(t, "state_recorded_inventory").Body, &inventories); err != nil {
		t.Fatal(err)
	}
	w.handle = func(rw http.ResponseWriter, r *http.Request, request []byte) bool {
		if strings.Contains(r.URL.Path, "/wazuh-states-") && !strings.Contains(string(request), `"term":{"wazuh.cluster.name":"ndwazuh"}`) {
			t.Errorf("indexer list did not select its manager")
		}
		for kind, body := range inventories {
			if r.URL.Path == "/wazuh-states-inventory-"+kind+"-*/_search" {
				w.reply(rw, recorded{Status: http.StatusOK, Body: body})
				return true
			}
		}
		return false
	}
	cl := clientOf(t, s, connect(t, s, w))
	read := func(kind string) StateList {
		t.Helper()
		out, err := cl.StateList(t.Context(), V(4, 14, 11), "ndwazuh",
			stateAgent{ID: "001", Name: "fixture-agent", RegisteredMS: 1_796_000_000_000},
			StateListQuery{Kind: kind, Limit: 1})
		if err != nil || out.State != "available" {
			t.Fatalf("%s: %+v %v", kind, out, err)
		}
		return out
	}
	var findings []VulnerabilityItem
	if err := json.Unmarshal(read(ListVulnerabilities).Items, &findings); err != nil || len(findings) != 1 {
		t.Fatalf("vulnerability items: %+v %v", findings, err)
	}
	finding := findings[0]
	if finding.ID != "CVE-2026-7210" || finding.Score != 3.7 || finding.PublishedAt == 0 || finding.DetectedAt == 0 ||
		len(finding.References) != 3 || !strings.HasPrefix(finding.Reference, "https://ubuntu.com/security/CVE-") {
		t.Fatalf("finding: %+v", finding)
	}
	for _, tt := range []struct{ kind, name, mac string }{
		{"network-cards", "eth0", "00:16:3e:00:01:02"},
		{"packages", "python3.12", ""},
		{"services", "systemd-tpm2-setup-early", ""},
		{"users", "root", ""},
		{"hotfixes", "", ""},
		{"browser-extensions", "", ""},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			var items []InventoryItem
			if err := json.Unmarshal(read(tt.kind).Items, &items); err != nil {
				t.Fatal(err)
			}
			if tt.name == "" {
				if len(items) != 0 {
					t.Fatalf("expected empty Linux inventory, have %+v", items)
				}
			} else if len(items) != 1 || items[0].Name != tt.name || items[0].MAC != tt.mac {
				t.Fatalf("inventory items: %+v", items)
			}
		})
	}
}
