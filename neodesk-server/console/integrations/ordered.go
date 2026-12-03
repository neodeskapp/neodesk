package integrations

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

// OrderedSink is a sink whose targets take their events one after the
// other, in the order they were emitted: a syslog receiver, which a SIEM
// reads as a stream. For each target only the oldest waiting delivery is
// tried; the ones after it wait until it went through, so a target that
// was down gets what it missed, in order, once it is back. Ordered
// deliveries are retried until they go through (backoff up to
// orderedBackoffCap) and the target isn't switched off for failures; an
// attempt that says Final gives up on that one event and the next one
// goes.
//
// Event ids are time-ordered (orderedID), so the deliveries of a target
// sort by their event id in the order the events were emitted; the audit
// feed emits the audit log in the order of its chain.
type OrderedSink interface {
	Sink
	// DeliverBatch hands the events to the target in order, one delivery
	// each. It returns how many the target took, and for the one after
	// them that it didn't take, the attempt (unused when all went).
	DeliverBatch(ctx context.Context, targetID string, ds []*Delivery, evs []Event) (int, Attempt)
}

const (
	// orderedBatch is how many deliveries of a target one round sends.
	orderedBatch = 200
	// orderedBackoffCap is the longest wait between two tries of a
	// target that is down, so it catches up soon after it is back.
	orderedBackoffCap = 5 * time.Minute
	// orderedTime is how long one round may send; the lock lasts lockFor.
	orderedTime = lockFor - 30*time.Second
)

// orderedBackoff is Backoff with the cap of ordered sinks.
func orderedBackoff(attempt int, jitter float64) time.Duration {
	d := Backoff(attempt, 0)
	if d > orderedBackoffCap {
		d = orderedBackoffCap
	}
	return d + time.Duration(float64(d)*0.2*jitter)
}

// stepOrdered sends, for every target of an ordered sink whose oldest
// waiting delivery is due, that delivery and the ones after it.
func (s *Service) stepOrdered(ctx context.Context, sem chan struct{}, wg *sync.WaitGroup) {
	for _, k := range s.allSinks() {
		ok, isOrdered := k.(OrderedSink)
		if !isOrdered {
			continue
		}
		targets, err := s.orderedTargets(ctx, k.Name())
		if err != nil {
			s.logError("Reading ordered deliveries:", err)
			continue
		}
		for _, target := range targets {
			if sem == nil {
				s.sendOrdered(ctx, ok, target)
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				defer func() { <-sem }()
				s.sendOrdered(ctx, ok, target)
			}(target)
		}
	}
}

func (s *Service) orderedTargets(ctx context.Context, sink string) ([]string, error) {
	rows, err := s.o.DB.Query(ctx, `SELECT DISTINCT target_id FROM integration_deliveries WHERE sink = ? AND status = 'pending'`, sink)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// sendOrdered sends a target's waiting deliveries from the oldest on. The
// oldest is locked first: while it is, no other instance starts on the
// target, and the ones after it are locked before anything is sent.
func (s *Service) sendOrdered(ctx context.Context, k OrderedSink, target string) {
	now := ms(s.o.Now())
	head, err := scanDelivery(s.o.DB.QueryRow(ctx, `SELECT `+deliveryColumns+` FROM integration_deliveries
		WHERE sink = ? AND target_id = ? AND status = 'pending' ORDER BY event_id, id LIMIT 1`, k.Name(), target))
	if err != nil {
		return // none waits any more
	}
	if int64(head.Next) > now {
		return
	}
	if now-int64(head.Created) > keepDeliveries.Milliseconds() {
		// a target down for longer than the log is kept: this one goes,
		// the next one is tried
		if s.claimOne(ctx, head.ID, now) {
			s.recordOrdered(ctx, head, Attempt{Err: "not delivered within 30 days", Final: true}, false)
			s.poke()
		}
		return
	}
	lock := s.id + ":" + uuid.NewString()
	until := now + lockFor.Milliseconds()
	res, err := s.o.DB.Exec(ctx, `UPDATE integration_deliveries SET locked_until_ms = ?, locked_by = ?
		WHERE id = ? AND status = 'pending' AND locked_until_ms < ?`, until, lock, head.ID, now)
	if err != nil {
		s.logError("Locking an ordered delivery:", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return // another instance sends to this target
	}
	if _, err := s.o.DB.Exec(ctx, `UPDATE integration_deliveries SET locked_until_ms = ?, locked_by = ?
		WHERE id IN (SELECT id FROM integration_deliveries WHERE sink = ? AND target_id = ? AND status = 'pending'
			AND locked_until_ms < ? AND event_id > ? ORDER BY event_id, id LIMIT ?)
		AND status = 'pending' AND locked_until_ms < ?`,
		until, lock, k.Name(), target, now, head.EventID, orderedBatch-1, now); err != nil {
		s.logError("Locking ordered deliveries:", err)
	}
	rows, err := s.o.DB.Query(ctx, `SELECT `+deliveryColumns+` FROM integration_deliveries WHERE locked_by = ? ORDER BY event_id, id`, lock)
	if err != nil {
		s.unlock(ctx, lock)
		return
	}
	var ds []*Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			break
		}
		ds = append(ds, d)
	}
	rows.Close()
	// the head first; anything that sorts before it was locked by no one
	// and stays for the next round
	if len(ds) == 0 || ds[0].ID != head.ID {
		s.unlock(ctx, lock)
		return
	}
	evs := make([]Event, 0, len(ds))
	for i, d := range ds {
		ev, err := loadEvent(ctx, s.o.DB, d.EventID)
		if err != nil {
			// an event that is gone can't go out: give up on it alone
			if i == 0 {
				s.recordOrdered(ctx, d, Attempt{Err: "the event is gone", Final: true}, false)
				s.unlock(ctx, lock)
				s.poke()
				return
			}
			ds = ds[:i]
			break
		}
		evs = append(evs, ev)
	}
	sendCtx, cancel := context.WithTimeout(ctx, orderedTime)
	start := time.Now()
	n, a := k.DeliverBatch(sendCtx, target, ds, evs)
	// a round that ran out of time is no failure of the target
	outOfTime := sendCtx.Err() != nil
	cancel()
	if n > len(ds) {
		n = len(ds)
	}
	wctx := context.WithoutCancel(ctx)
	if n > 0 {
		took := time.Since(start) / time.Duration(n)
		for i, d := range ds[:n] {
			s.recordOrdered(wctx, d, Attempt{OK: true, Duration: took}, i == n-1)
		}
	}
	if n < len(ds) && ctx.Err() == nil && !outOfTime {
		s.recordOrdered(wctx, ds[n], a, true)
	}
	s.unlock(wctx, lock)
	if n > 0 {
		s.poke() // the next ones of this target may go now
	}
}

// claimOne locks one delivery for this instance; false when another has it.
func (s *Service) claimOne(ctx context.Context, id string, now int64) bool {
	res, err := s.o.DB.Exec(ctx, `UPDATE integration_deliveries SET locked_until_ms = ?, locked_by = ?
		WHERE id = ? AND status = 'pending' AND locked_until_ms < ?`, now+lockFor.Milliseconds(), s.id, id, now)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

func (s *Service) unlock(ctx context.Context, lock string) {
	_, _ = s.o.DB.Exec(context.WithoutCancel(ctx), `UPDATE integration_deliveries SET locked_until_ms = 0, locked_by = '' WHERE locked_by = ?`, lock)
}

// recordOrdered records one attempt of an ordered delivery.
// note says to keep the outcome on the target too (once per round).
func (s *Service) recordOrdered(ctx context.Context, d *Delivery, a Attempt, note bool) {
	now := s.o.Now()
	d.Attempts++
	d.LastStatus = a.Status
	d.LastError = clip(a.Err, 500)
	d.ResponseExcerpt = clip(a.Excerpt, ExcerptBytes)
	d.DurationMS = a.Duration.Milliseconds()
	switch {
	case a.OK:
		d.Status = StatusSucceeded
	case a.Final:
		d.Status = StatusFailed
	default:
		d.Status = StatusPending
		wait := orderedBackoff(d.Attempts, s.jitter())
		if a.RetryAfter > wait {
			wait = min(a.RetryAfter, orderedBackoffCap)
		}
		d.Next = httpx.MilliTime(ms(now.Add(wait)))
	}
	if _, err := s.o.DB.Exec(ctx, `UPDATE integration_deliveries SET status = ?, attempts = ?, next_ms = ?, locked_until_ms = 0,
		locked_by = '', last_status = ?, last_error = ?, response_excerpt = ?, duration_ms = ?, updated_ms = ? WHERE id = ?`,
		d.Status, d.Attempts, d.Next, d.LastStatus, d.LastError, d.ResponseExcerpt, d.DurationMS, ms(now), d.ID); err != nil {
		s.logError("Recording delivery "+d.ID+":", err)
		return
	}
	if note {
		s.noteOutcome(ctx, d.TargetID, a.OK, now)
	}
}
