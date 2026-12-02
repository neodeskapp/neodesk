package updater

import (
	"strings"
	"testing"
)

// A preflight with too little disk says the sizes in decimal units, as
// people read them.
func TestDiskIssueSaysDecimalSizes(t *testing.T) {
	avail, no := int64(300_000_000), false
	var out Preflight
	(&Service{}).diskIssue(&out, Disk{AvailableBytes: &avail, MinimumFreeBytes: 536_870_912, Path: "/opt", Supported: true, Sufficient: &no})
	if len(out.Issues) != 1 || !strings.HasSuffix(out.Issues[0], ": 300 MB available, 536.9 MB required") {
		t.Errorf("issues %q", out.Issues)
	}
}
