package ratelimit

import (
	"bytes"
	"io"
	"testing"
)

// TestBandwidthCountsWhatWentThrough: the bytes a session transferred are
// the bytes read and written, not the budget the limiter granted; a read
// at the end of its data takes back what it didn't use.
func TestBandwidthCountsWhatWentThrough(t *testing.T) {
	bl := NewBandwidthLimiter(1000, 250)
	if _, err := io.Copy(io.Discard, bl.WrapReader(bytes.NewReader(make([]byte, 100)))); err != nil {
		t.Fatal(err)
	}
	if got := bl.Stats().TotalBytesTransferred; got != 100 {
		t.Errorf("transferred %d bytes, want 100", got)
	}
}
