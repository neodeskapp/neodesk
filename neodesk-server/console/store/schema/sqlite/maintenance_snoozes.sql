-- maintenance_snoozes on SQLite: alert rules paused until a time (device_id '') and rules
-- muted for one device. The Go console added it.
CREATE TABLE IF NOT EXISTS maintenance_snoozes (
    id TEXT PRIMARY KEY,
    rule_id INTEGER NOT NULL,
    device_id TEXT NOT NULL DEFAULT '',
    until_ms INTEGER NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    created_by_id INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_maintenance_snoozes_rule ON maintenance_snoozes (rule_id, device_id);
