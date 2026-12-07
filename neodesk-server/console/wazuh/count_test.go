package wazuh

import "testing"

// The server's English messages say "1 node" and "1 file ... it", not
// "1 nodes" and "1 files ... them".
func TestEnglishCountsAgreeWithTheirNumber(t *testing.T) {
	for got, want := range map[string]string{
		englishCount(1, "node", "nodes"):                               "1 node",
		englishCount(0, "node", "nodes"):                               "0 nodes",
		englishCount(int64(2), "document", "documents"):                "2 documents",
		englishCount(1, "more check", "more checks"):                   "1 more check",
		filesSentence("Keeps the %s as %s.", 1, "it was", "they were"): "Keeps the 1 file as it was.",
		filesSentence("Keeps the %s as %s.", 4, "it was", "they were"): "Keeps the 4 files as they were.",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
