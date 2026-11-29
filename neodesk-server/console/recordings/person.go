package recordings

import (
	"context"
	"fmt"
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

// Unname keeps the recordings of the account's sessions and takes the
// account out of them: the user ID and the name of the person who ran
// them are cleared. It answers how many it changed.
func (s *Service) Unname(ctx context.Context, userID int64) (int64, error) {
	res, err := s.db.Exec(ctx, `UPDATE recording_recordings SET user_id = NULL, username = '' WHERE user_id = ?`, userID)
	if err != nil {
		return 0, fmt.Errorf("recordings: unname account %d: %w", userID, err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
