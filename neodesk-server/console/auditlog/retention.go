package auditlog

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// RetentionKey is the server_config key of the days the audit log and the
// server events are kept. The server's event writer reads the same key
// (audit.RetentionKey).
const RetentionKey = "activity_retention_days"

// DefaultRetentionDays is the retention where none is set. 0 keeps
// everything until someone deletes it.
const DefaultRetentionDays = 90

// MaxRetentionDays is the longest retention the setting takes (ten years).
const MaxRetentionDays = 3650

// RetentionDays is the saved retention: DefaultRetentionDays when none is
// saved, the table is missing or the value is no whole number from 0 to
// MaxRetentionDays.
func RetentionDays(ctx context.Context, q store.Querier) int {
	var value string
	err := q.QueryRow(ctx, `SELECT value FROM server_config WHERE key = ?`, RetentionKey).Scan(&value)
	if err != nil {
		return DefaultRetentionDays
	}
	if days, ok := ParseRetention(value); ok {
		return days
	}
	return DefaultRetentionDays
}

// ParseRetention reads a saved retention.
func ParseRetention(value string) (int, bool) {
	days, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || days < 0 || days > MaxRetentionDays {
		return 0, false
	}
	return days, true
}

// ErrRetentionRange refuses a retention outside 0 to MaxRetentionDays.
var ErrRetentionRange = errors.New("the retention is a whole number of days from 0 to 3650")

// SetRetentionDays saves the retention.
func SetRetentionDays(ctx context.Context, db *store.DB, days int) error {
	if days < 0 || days > MaxRetentionDays {
		return ErrRetentionRange
	}
	_, err := db.Exec(ctx, `INSERT INTO server_config (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		RetentionKey, strconv.Itoa(days))
	return err
}
