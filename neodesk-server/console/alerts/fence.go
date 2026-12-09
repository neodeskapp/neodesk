package alerts

import (
	"context"
	"strconv"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// The settings of the fence of automatic isolation, in the console's
// settings table. Without a row automatic isolation is off.
const (
	FenceAutoIsolateKey   = "response_auto_isolate"
	FencePerHourKey       = "response_auto_isolate_per_hour"
	FencePerSourceHourKey = "response_auto_isolate_per_source_hour"
	// The caps of the other automatic actions (end sessions, block, lock,
	// message)
	FenceActionsPerHourKey       = "response_auto_actions_per_hour"
	FenceActionsPerSourceHourKey = "response_auto_actions_per_source_hour"
)

// ResponseFence is the fence as stored: the switch and the caps (0 for
// the API server's defaults).
type ResponseFence struct {
	AutoIsolate          bool
	PerHour              int
	PerSourceHour        int
	ActionsPerHour       int
	ActionsPerSourceHour int
}

// ReadResponseFence reads the fence; a fence that can't be read is off.
func ReadResponseFence(ctx context.Context, db *store.DB) ResponseFence {
	var f ResponseFence
	rows, err := db.Query(ctx, `SELECT key, value FROM settings WHERE key IN (?, ?, ?, ?, ?)`, FenceAutoIsolateKey, FencePerHourKey,
		FencePerSourceHourKey, FenceActionsPerHourKey, FenceActionsPerSourceHourKey)
	if err != nil {
		return ResponseFence{}
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if rows.Scan(&key, &value) != nil {
			return ResponseFence{}
		}
		switch key {
		case FenceAutoIsolateKey:
			f.AutoIsolate = value == "true"
		case FencePerHourKey:
			f.PerHour, _ = strconv.Atoi(value)
		case FencePerSourceHourKey:
			f.PerSourceHour, _ = strconv.Atoi(value)
		case FenceActionsPerHourKey:
			f.ActionsPerHour, _ = strconv.Atoi(value)
		case FenceActionsPerSourceHourKey:
			f.ActionsPerSourceHour, _ = strconv.Atoi(value)
		}
	}
	if rows.Err() != nil {
		return ResponseFence{}
	}
	return f
}

// WriteResponseFence stores the fence.
func WriteResponseFence(ctx context.Context, db *store.DB, f ResponseFence) error {
	return db.InTx(ctx, func(tx *store.Tx) error {
		for key, value := range map[string]string{
			FenceAutoIsolateKey:          strconv.FormatBool(f.AutoIsolate),
			FencePerHourKey:              strconv.Itoa(f.PerHour),
			FencePerSourceHourKey:        strconv.Itoa(f.PerSourceHour),
			FenceActionsPerHourKey:       strconv.Itoa(f.ActionsPerHour),
			FenceActionsPerSourceHourKey: strconv.Itoa(f.ActionsPerSourceHour),
		} {
			if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
				key, value); err != nil {
				return err
			}
		}
		return nil
	})
}
