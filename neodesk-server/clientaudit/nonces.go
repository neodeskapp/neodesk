package clientaudit

import (
	"context"
	"strings"
	"sync"
	"time"
)

// The client gives every report a nonce and posts it again, with the same
// nonce, after a transport error, a 5xx or a 2xx with an error body (its
// post_audit_async, for at most two minutes). When the first post was
// stored but its answer got lost, the retry must not store the report a
// second time (#914). Nonces remembers the nonces of the reports a
// listener takes; each listener keeps one.
//
// A nonce is first claimed (pending) while its report is written, and
// committed once the write succeeded; only a committed nonce answers a
// retry as stored, so a retry never hears "stored" for a report whose
// write then fails. A retry that meets a pending claim waits for its
// outcome, at most NonceWait, and otherwise gets a retryable answer.
//
// A report without a nonce (a stock RustDesk client) is stored each time.

// NonceWindow is how long a committed nonce is remembered, from its
// commit; the client stops retrying after two minutes.
const NonceWindow = 5 * time.Minute

// NonceWait is the longest a retry waits for the outcome of a pending
// claim of its nonce.
const NonceWait = 5 * time.Second

// maxNonces bounds the memory. At the limit a report is stored without a
// claim: a retry of it could then be stored twice, but no report is
// refused for want of memory. Committed nonces expire in commit order, so
// the limit holds only while more than maxNonces reports arrive within
// NonceWindow.
const maxNonces = 100_000

// maxNonceWaiters bounds the requests that wait for another request's
// claim at once; past it a duplicate gets the retryable answer at once
// instead of holding a request and a timer for up to NonceWait.
const maxNonceWaiters = 64

// Outcome is what a claim found.
type Outcome int

const (
	// Take: store the report (and Commit or Release the claim).
	Take Outcome = iota
	// Stored: a report with this nonce was stored within NonceWindow;
	// answer as stored without storing it again.
	Stored
	// Busy: another request with this nonce is still writing it; answer
	// with a retryable error.
	Busy
)

type nonceEntry struct {
	id        uint64
	committed time.Time // zero while pending
	done      chan struct{}
}

type expiry struct {
	key string
	id  uint64
	at  time.Time
}

// Nonces is the memory of the nonces of reports taken.
type Nonces struct {
	mu    sync.Mutex
	seen  map[string]*nonceEntry
	queue []expiry // committed nonces, oldest commit first
	next  uint64
	now   func() time.Time
	wait  time.Duration
	max   int
	// waiting counts the requests waiting for another one's claim, at
	// most maxWaiters
	waiting    int
	maxWaiters int
}

// NewNonces returns an empty memory.
func NewNonces() *Nonces {
	return &Nonces{seen: map[string]*nonceEntry{}, now: time.Now, wait: NonceWait, max: maxNonces, maxWaiters: maxNonceWaiters}
}

// Claim is one request's hold on a nonce. The zero Claim holds nothing:
// Commit and Release do nothing.
type Claim struct {
	n   *Nonces
	key string
	id  uint64
}

func nonceKey(path, hostID, nonce string) string {
	return path + "\x00" + hostID + "\x00" + nonce
}

// expire drops the committed nonces older than NonceWindow. It visits only
// expired entries (and stale queue items of nonces claimed again), never
// the whole memory. Callers hold mu.
func (n *Nonces) expire(now time.Time) {
	i := 0
	for ; i < len(n.queue) && now.Sub(n.queue[i].at) >= NonceWindow; i++ {
		q := n.queue[i]
		if e, ok := n.seen[q.key]; ok && e.id == q.id {
			delete(n.seen, q.key)
		}
	}
	// The expired head is dropped without copying the rest; its slots are
	// cleared first, so the backing array holds no expired key until
	// append moves the queue to a new one
	clear(n.queue[:i])
	n.queue = n.queue[i:]
}

// Claim takes the nonce of a report `path` from `hostID` before it is
// written. Take comes with a Claim to Commit after the write and Release
// otherwise (a deferred Release after Commit does nothing).
func (n *Nonces) Claim(ctx context.Context, path, hostID, nonce string) (Claim, Outcome) {
	if n == nil {
		return Claim{}, Take
	}
	nonce = strings.TrimSpace(nonce)
	if nonce == "" || len(nonce) > 128 {
		return Claim{}, Take
	}
	key := nonceKey(path, hostID, nonce)
	var timer <-chan time.Time
	for {
		n.mu.Lock()
		now := n.now()
		n.expire(now)
		e, ok := n.seen[key]
		switch {
		case !ok:
			if len(n.seen) >= n.max {
				n.mu.Unlock()
				return Claim{}, Take
			}
			n.next++
			n.seen[key] = &nonceEntry{id: n.next, done: make(chan struct{})}
			c := Claim{n: n, key: key, id: n.next}
			n.mu.Unlock()
			return c, Take
		case !e.committed.IsZero():
			n.mu.Unlock()
			return Claim{}, Stored
		}
		if n.waiting >= n.maxWaiters {
			n.mu.Unlock()
			return Claim{}, Busy
		}
		n.waiting++
		done := e.done
		n.mu.Unlock()
		if timer == nil {
			timer = time.After(n.wait)
		}
		var outcome Outcome
		waited := true
		select {
		case <-done:
			// committed or released: look again
			waited = false
		case <-timer:
			outcome = Busy
		case <-ctx.Done():
			outcome = Busy
		}
		n.mu.Lock()
		n.waiting--
		n.mu.Unlock()
		if waited {
			return Claim{}, outcome
		}
	}
}

// Commit marks the claimed nonce as stored, from now on for NonceWindow.
func (c Claim) Commit() {
	if c.n == nil {
		return
	}
	n := c.n
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.seen[c.key]
	if !ok || e.id != c.id || !e.committed.IsZero() {
		return
	}
	e.committed = n.now()
	n.queue = append(n.queue, expiry{key: c.key, id: c.id, at: e.committed})
	close(e.done)
}

// Release gives up a claim whose report was not stored, so a retry stores
// it. It removes only this claim, and only while it is pending.
func (c Claim) Release() {
	if c.n == nil {
		return
	}
	n := c.n
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.seen[c.key]
	if !ok || e.id != c.id || !e.committed.IsZero() {
		return
	}
	delete(n.seen, c.key)
	close(e.done)
}
