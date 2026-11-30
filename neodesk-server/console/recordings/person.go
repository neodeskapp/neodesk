package recordings

import (
	"context"
	"fmt"
	"sort"
)

// The recordings of one console account, for the export and the erasure
// of its personal data (routes/users): the sessions the account ran are
// the rows with its user_id.

// OfAccount lists the recordings of the sessions the account ran, the
// oldest first.
func (s *Service) OfAccount(ctx context.Context, userID int64) ([]*Recording, error) {
	rows, err := s.db.Query(ctx, `SELECT `+recordingColumns+` FROM recording_recordings
		WHERE user_id = ? ORDER BY started_ms, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("recordings: of account %d: %w", userID, err)
	}
	defer rows.Close()
	out := []*Recording{}
	for rows.Next() {
		r, err := scanRecording(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// HeldError stops an account's erasure: recordings of its sessions are
// under legal hold.
type HeldError struct {
	// Held are the held recordings, the oldest first.
	Held []*Recording
}

func (e *HeldError) Error() string {
	return fmt.Sprintf("recordings: %d recordings of the account are under legal hold", len(e.Held))
}

// EraseAccount takes the recordings of the sessions the account ran out
// of the account, for its erasure: with del they are deleted, else they
// stay without the user ID and the name of the person who ran them. It
// answers how many it deleted or kept.
//
// The legal hold check and the change are one step. Every recording of
// the account is locked the way Hold, Release and Delete lock it, the
// holds are read again under those locks, and one recording under hold
// stops it with *HeldError before anything changes. A hold asked for
// meanwhile waits until the recordings are done. A recording that
// started after the list was read loses the account too, unless it is
// held.
func (s *Service) EraseAccount(ctx context.Context, userID int64, del bool) (int64, error) {
	list, err := s.OfAccount(ctx, userID)
	if err != nil {
		return 0, err
	}
	ids := make([]string, len(list))
	for i, r := range list {
		ids[i] = r.ID
	}
	// One order for every caller that locks more than one
	sort.Strings(ids)
	unlocks := make([]func(), 0, len(ids))
	defer func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}()
	for _, id := range ids {
		unlocks = append(unlocks, s.lock(id))
	}
	held, err := s.Held(ctx, ids)
	if err != nil {
		return 0, err
	}
	if len(held) > 0 {
		sort.Slice(held, func(i, j int) bool {
			if held[i].StartedMS != held[j].StartedMS {
				return held[i].StartedMS < held[j].StartedMS
			}
			return held[i].ID < held[j].ID
		})
		return 0, &HeldError{Held: held}
	}
	if s.afterHoldCheck != nil {
		s.afterHoldCheck()
	}
	var n int64
	if del {
		for _, r := range list {
			if err := s.deleteLocked(ctx, r); err != nil {
				return n, err
			}
			n++
		}
	}
	res, err := s.db.Exec(ctx, `UPDATE recording_recordings SET user_id = NULL, username = '' WHERE user_id = ? AND `+notHeldSQL, userID)
	if err != nil {
		return n, fmt.Errorf("recordings: unname account %d: %w", userID, err)
	}
	if !del {
		n, _ = res.RowsAffected()
	}
	return n, nil
}
