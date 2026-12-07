package wazuh

import (
	"net/http"
	"strings"
	"testing"
)

func TestStateInventorySummaryReadsRecordedWazuhDocuments(t *testing.T) {
	s := testService(t, nil)
	w := newFake(t)
	w.handle = func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path != "/_msearch" {
			return false
		}
		if strings.Count(string(body), `"term":{"wazuh.cluster.name":"ndwazuh"}`) != 6 {
			t.Errorf("each inventory search must select its manager")
		}
		w.reply(rw, load(t, "state_recorded_inventory_summary"))
		return true
	}
	cl := clientOf(t, s, connect(t, s, w))
	// This is an actual 4.14.11 multi-search answer with the agent
	// name and MAC addresses replaced.
	got, err := cl.InventorySummary(t.Context(), V(4, 14, 11), "ndwazuh",
		[]stateAgent{{ID: "001", Name: "fixture-agent", Linked: true}})
	inv := got["001"]
	if err != nil || len(inv.MACs) != 5 || inv.MACs[0] != "00:16:3e:00:02:00" || inv.Serial != "" ||
		inv.Hotfixes != 0 || inv.Services == nil || *inv.Services != 160 || inv.Users == nil || *inv.Users != 42 ||
		inv.BrowserExtensions == nil || *inv.BrowserExtensions != 0 {
		t.Fatalf("inventory summary: %+v %v", inv, err)
	}
}
