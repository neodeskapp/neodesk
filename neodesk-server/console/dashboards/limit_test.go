package dashboards

import (
	"strings"
	"testing"
)

// The refusal of a layout over the limit names the limit as a size people
// read, in decimal units.
func TestTooLargeNamesTheLimit(t *testing.T) {
	err := tooLarge(make([]byte, MaxBodyBytes+1))
	if err == nil || !strings.Contains(err.Error(), "The layout is larger than 256 kB.") {
		t.Errorf("error %v", err)
	}
}
