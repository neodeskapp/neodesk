// Package gate decides what this server may do beyond the free feature
// set. It is the one place that answers such a question, with one function
// per feature, so that a licence check can go behind a function later
// without a change to its callers.
//
// There is no licence code. Every gate is closed for every server.
package gate

import (
	"sync/atomic"
	"testing"
)

// hidePoweredBy is the answer of HidePoweredBy. Only a test changes it.
var hidePoweredBy atomic.Bool

// HidePoweredBy reports whether this server may hide the "Powered by
// NeoDesk" badge that custom branding carries. It may not: the answer is
// false for every server. The console, the mails, the public pages and the
// branding sent to the NeoDesk apps all ask here, on the server; a browser
// or a client never decides.
func HidePoweredBy() bool {
	return hidePoweredBy.Load()
}

// OpenHidePoweredBy opens the HidePoweredBy gate for the rest of a test
// and closes it again when the test ends. It panics outside a test binary.
func OpenHidePoweredBy(t testing.TB) {
	if !testing.Testing() {
		panic("gate: OpenHidePoweredBy is for tests")
	}
	t.Helper()
	hidePoweredBy.Store(true)
	t.Cleanup(func() { hidePoweredBy.Store(false) })
}
