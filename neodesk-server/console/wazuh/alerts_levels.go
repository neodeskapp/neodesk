package wazuh

import (
	"context"
	"strings"
	"time"
)

// LevelBands counts imported alerts by the band of their Wazuh level:
// low 0 to 6, medium 7 to 11, high 12 to 14, critical 15 and up. A row
// counts once however often it repeated, like a row of the lists.
type LevelBands struct {
	Low      int64 `json:"low_count"`
	Medium   int64 `json:"medium_count"`
	High     int64 `json:"high_count"`
	Critical int64 `json:"critical_count"`
}

func (b *LevelBands) add(level int, n int64) {
	switch {
	case level >= 15:
		b.Critical += n
	case level >= 12:
		b.High += n
	case level >= 7:
		b.Medium += n
	default:
		b.Low += n
	}
}

// AlertLevels counts the rows whose last alert is in the last 24 hours
// and in the last 7 days, the same rows a list with from= that time
// shows.
type AlertLevels struct {
	LastDay  LevelBands `json:"last_day"`
	LastWeek LevelBands `json:"last_week"`
}

// DeviceAlerts is what a linked agent's entry in the device's answer says
// about the imported alerts of the device from its connection: whether
// the connection imports alerts, the counts by level band and how many
// rows are stored in all. It is null when the import is off and nothing
// is stored.
type DeviceAlerts struct {
	Importing bool `json:"importing"`
	AlertLevels
	Total int64 `json:"total_count"`
}

// alertLevelsBy counts the visible rows of linked devices by device; cond
// narrows them further (with args).
func (s *Service) alertLevelsBy(ctx context.Context, cond string, args ...any) (map[string]*AlertLevels, error) {
	now := s.o.Now()
	day := now.Add(-24 * time.Hour).UnixMilli()
	week := now.Add(-7 * 24 * time.Hour).UnixMilli()
	where := []string{visibleAlerts, `a.device_id <> ''`, `a.last_ms >= ?`}
	if !orgDevicesExist(ctx, s.o.DB) {
		where[0] = `1 = 1`
	}
	if cond != "" {
		where = append(where, cond)
	}
	rows, err := s.o.DB.Query(ctx, `SELECT a.device_id, a.level, CASE WHEN a.last_ms >= ? THEN 1 ELSE 0 END AS recent, COUNT(*)
		FROM wazuh_alerts a JOIN wazuh_connections c ON c.id = a.connection_id
		WHERE `+strings.Join(where, " AND ")+` GROUP BY a.device_id, a.level, recent`, append([]any{day, week}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*AlertLevels{}
	for rows.Next() {
		var device string
		var level, recent int
		var n int64
		if err := rows.Scan(&device, &level, &recent, &n); err != nil {
			return nil, err
		}
		l := out[device]
		if l == nil {
			l = &AlertLevels{}
			out[device] = l
		}
		l.LastWeek.add(level, n)
		if recent == 1 {
			l.LastDay.add(level, n)
		}
	}
	return out, rows.Err()
}

// deviceAlerts is the summary of a device's alerts from one connection.
func (s *Service) deviceAlerts(ctx context.Context, c *Connection, deviceID string) (*DeviceAlerts, error) {
	out := &DeviceAlerts{Importing: alertImportOn(c)}
	cond := visibleAlerts
	if !orgDevicesExist(ctx, s.o.DB) {
		cond = `1 = 1`
	}
	// device_id <> '' is the condition of the index on a device's alerts:
	// without it the count reads every row of the connection
	if err := s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_alerts a JOIN wazuh_connections c ON c.id = a.connection_id
		WHERE a.connection_id = ? AND a.device_id = ? AND a.device_id <> '' AND `+cond, c.ID, deviceID).Scan(&out.Total); err != nil {
		return nil, err
	}
	if !out.Importing && out.Total == 0 {
		return nil, nil
	}
	if out.Total > 0 {
		levels, err := s.alertLevelsBy(ctx, `a.connection_id = ? AND a.device_id = ?`, c.ID, deviceID)
		if err != nil {
			return nil, err
		}
		if l := levels[deviceID]; l != nil {
			out.AlertLevels = *l
		}
	}
	return out, nil
}

// AlertLevels counts the imported alerts of the linked devices that
// allowed admits, over every connection, by level band.
func (s *Service) AlertLevels(ctx context.Context, allowed func(string) bool) (*AlertLevels, error) {
	byDevice, err := s.alertLevelsBy(ctx, "")
	if err != nil {
		return nil, err
	}
	out := &AlertLevels{}
	for device, l := range byDevice {
		if !allowed(device) {
			continue
		}
		for _, p := range []struct{ dst, src *LevelBands }{{&out.LastDay, &l.LastDay}, {&out.LastWeek, &l.LastWeek}} {
			p.dst.Low += p.src.Low
			p.dst.Medium += p.src.Medium
			p.dst.High += p.src.High
			p.dst.Critical += p.src.Critical
		}
	}
	return out, nil
}

// AlertImportAvailable reports whether an enabled connection imports
// alerts.
func (s *Service) AlertImportAvailable(ctx context.Context) (bool, error) {
	var on bool
	err := s.o.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM wazuh_connections c
		WHERE c.enabled = 1 AND c.sync_alerts = 1 AND (c.scope = 'server' OR EXISTS (
			SELECT 1 FROM organizations o WHERE o.id = c.org_id)))`).Scan(&on)
	return on, err
}
