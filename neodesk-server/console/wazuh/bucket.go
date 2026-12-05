package wazuh

import (
	"context"
	"sync"
	"time"
)

// DefaultBudget is how many requests a connection sends a minute when it
// names no budget of its own. Wazuh's API takes 300 a minute from all its
// users together and then blocks every one of them for the rest of the
// minute; 30 leaves room for the dashboard and everyone else.
const DefaultBudget = 30

// MaxBudget is the highest budget a connection may name: Wazuh's own
// limit.
const MaxBudget = 300

// bucket is a token bucket: perMinute tokens come back evenly over a
// minute, and up to perMinute are kept. Every request of a connection,
// to the API and to the indexer, takes one.
type bucket struct {
	mu        sync.Mutex
	perMinute int
	tokens    float64
	last      time.Time
	now       func() time.Time
	// waiting is how many requests wait for a token now
	waiting int
}

func newBucket(perMinute int, now func() time.Time) *bucket {
	if perMinute <= 0 {
		perMinute = DefaultBudget
	}
	return &bucket{perMinute: perMinute, tokens: float64(perMinute), last: now(), now: now}
}

// setRate changes the budget; the tokens kept stay, up to the new size.
func (b *bucket) setRate(perMinute int) {
	if perMinute <= 0 {
		perMinute = DefaultBudget
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	b.perMinute = perMinute
	if b.tokens > float64(perMinute) {
		b.tokens = float64(perMinute)
	}
}

func (b *bucket) refill() {
	now := b.now()
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Minutes() * float64(b.perMinute)
		if b.tokens > float64(b.perMinute) {
			b.tokens = float64(b.perMinute)
		}
	}
	b.last = now
}

// reserve takes a token and says how long to wait before using it: zero
// when one was there. The token is taken either way, so requests that
// wait are served in order.
func (b *bucket) reserve() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill()
	b.tokens--
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / float64(b.perMinute) * float64(time.Minute))
}

// giveBack returns a token a request that waited did not use.
func (b *bucket) giveBack() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens++
}

// Wait takes a token, waiting for it when the budget is used up, and
// answers how long it waited. It gives up when ctx ends.
func (b *bucket) Wait(ctx context.Context) (time.Duration, error) {
	d := b.reserve()
	if d <= 0 {
		return 0, nil
	}
	b.mu.Lock()
	b.waiting++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.waiting--
		b.mu.Unlock()
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return d, nil
	case <-ctx.Done():
		b.giveBack()
		return 0, ctx.Err()
	}
}

// Waiting is how many requests wait for a token now.
func (b *bucket) Waiting() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waiting
}
