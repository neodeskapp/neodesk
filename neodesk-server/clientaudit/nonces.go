package clientaudit

import (
	"strings"
	"sync"
	"time"
)

// The client gives every report a nonce and posts it again, with the same
// nonce, after a transport error, a 5xx or a 2xx with an error body (its
// post_audit_async, for at most two minutes). When the first post was
// stored but its answer got lost, the retry must not store the report a
// second time. Nonces remembers the nonces of stored reports for
// NonceWindow; each listener keeps one.
//
// A report without a nonce (a stock RustDesk client) is stored each time.

// NonceWindow is how long a report's nonce is remembered; the client stops
// retrying after two minutes.
const NonceWindow = 5 * time.Minute

// maxNonces bounds the memory: past it, reports are stored without the
// check until older nonces expire.
const maxNonces = 100_000

// Nonces is the memory of the nonces of reports taken.
type Nonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

// NewNonces returns an empty memory.
func NewNonces() *Nonces {
	return &Nonces{seen: map[string]time.Time{}, now: time.Now}
}

func nonceKey(path, hostID, nonce string) string {
	return path + "\x00" + hostID + "\x00" + nonce
}

// Claim takes the nonce of a report `path` from `hostID` before it is
// stored: false when a report with it was taken within NonceWindow, so this
// one is a retry to answer as stored without storing it again. A report
// with no nonce is always taken. Call Release when the store then fails,
// so the client's retry stores it.
func (n *Nonces) Claim(path, hostID, nonce string) bool {
	if n == nil {
		return true
	}
	nonce = strings.TrimSpace(nonce)
	if nonce == "" || len(nonce) > 128 {
		return true
	}
	key := nonceKey(path, hostID, nonce)
	now := n.now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if at, ok := n.seen[key]; ok && now.Sub(at) < NonceWindow {
		return false
	}
	if len(n.seen) >= maxNonces {
		for k, at := range n.seen {
			if now.Sub(at) >= NonceWindow {
				delete(n.seen, k)
			}
		}
		if len(n.seen) >= maxNonces {
			return true
		}
	}
	n.seen[key] = now
	return true
}

// Release forgets a nonce Claim took, after the report failed to store.
func (n *Nonces) Release(path, hostID, nonce string) {
	nonce = strings.TrimSpace(nonce)
	if n == nil || nonce == "" {
		return
	}
	n.mu.Lock()
	delete(n.seen, nonceKey(path, hostID, nonce))
	n.mu.Unlock()
}
