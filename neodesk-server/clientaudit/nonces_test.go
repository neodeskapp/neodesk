package clientaudit

import (
	"testing"
	"time"
)

// A client's retry of a report this listener took is answered without
// being stored again (neodeskapp/neodesk#914); a failed store lets the
// retry through, and a report without a nonce is always taken.
func TestARetriedReportIsTakenOnce(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	n := NewNonces()
	n.now = func() time.Time { return now }
	if !n.Claim("conn", "900100001", "a1") {
		t.Fatal("the first report")
	}
	if n.Claim("conn", "900100001", "a1") {
		t.Fatal("its retry was taken again")
	}
	if !n.Claim("conn", "900100002", "a1") || !n.Claim("file", "900100001", "a1") {
		t.Fatal("another device's or another list's report with the same nonce")
	}
	if !n.Claim("conn", "900100001", "") || !n.Claim("conn", "900100001", "") {
		t.Fatal("a report without a nonce (stock RustDesk)")
	}
	n.Claim("alarm", "900100001", "b2")
	n.Release("alarm", "900100001", "b2")
	if !n.Claim("alarm", "900100001", "b2") {
		t.Fatal("the retry of a report whose store failed")
	}
	now = now.Add(NonceWindow)
	if !n.Claim("conn", "900100001", "a1") {
		t.Fatal("a nonce after the window")
	}
	var none *Nonces
	if !none.Claim("conn", "x", "y") {
		t.Fatal("no memory takes every report")
	}
	none.Release("conn", "x", "y")
}
