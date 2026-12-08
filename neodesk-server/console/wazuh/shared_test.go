package wazuh

import "testing"

// Each address proves itself (W98): two connections are on one manager by
// their API address only when both API logins worked, by their indexer
// address only when both indexer logins worked, and by what the manager
// said of itself only with both API proofs. A made-up login ties nothing.
func TestEachAddressProvesItself(t *testing.T) {
	base := func(id string) *Connection {
		return &Connection{ID: id, APIURL: "https://api.example.org:55000", IndexerURL: "https://idx.example.org:9200",
			StateManager: "wazuh.manager", ManagerHost: "wazuh.manager", APICertSHA256: "ab"}
	}
	for _, c := range []struct {
		name                   string
		apiA, apiB, idxA, idxB int64
		sameAPI, sameIdentity  bool
		want                   bool
	}{
		{"nothing proven", 0, 0, 0, 0, true, true, false},
		{"one API proven", 1, 0, 0, 0, true, true, false},
		{"both API proven, same address", 1, 1, 0, 0, true, false, true},
		{"both API proven, same identity under two names", 1, 1, 0, 0, false, true, true},
		{"API proven, indexer only on one side, other API", 1, 1, 1, 0, false, false, false},
		{"both indexers proven, other API", 1, 1, 1, 1, false, false, true},
		{"indexers proven, APIs not", 0, 0, 1, 1, false, false, true},
	} {
		a, b := base("a"), base("b")
		a.ProvenMS, b.ProvenMS, a.IndexerProvenMS, b.IndexerProvenMS = c.apiA, c.apiB, c.idxA, c.idxB
		if !c.sameAPI {
			b.APIURL = "https://other.example.org:55000"
		}
		if !c.sameIdentity {
			b.ManagerHost, b.APICertSHA256 = "other", "cd"
		}
		if got := OnOneManager(a, b); got != c.want {
			t.Errorf("%s: on one manager %v, want %v", c.name, got, c.want)
		}
	}
}
