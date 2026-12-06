package wazuh

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
)

const installationIDKey = "wazuh_installation_id"

// installationID follows the database through a restore or a backend move.
// Read it from the database so a running node also sees a settings restore.
func (s *Service) installationID(ctx context.Context) (string, error) {
	db := s.o.DB
	read := func() (string, error) {
		var id string
		err := db.QueryRow(ctx, "SELECT value FROM settings WHERE key = ?", installationIDKey).Scan(&id)
		if err != nil {
			return "", err
		}
		parsed, err := uuid.Parse(id)
		if err != nil || parsed.Version() != 4 || parsed.String() != id {
			return "", errors.New("invalid Wazuh installation ID")
		}
		return id, nil
	}
	if id, err := read(); !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	if _, err := db.Exec(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`,
		installationIDKey, id.String()); err != nil {
		return "", err
	}
	return read()
}
