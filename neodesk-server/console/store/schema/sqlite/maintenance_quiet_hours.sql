-- maintenance_quiet_hours on SQLite: the quiet hours of an alert rule: days and hours when
-- its alerts are recorded but not sent. The Go console added it.
CREATE TABLE IF NOT EXISTS maintenance_quiet_hours (
    rule_id INTEGER PRIMARY KEY,
    days TEXT NOT NULL DEFAULT '',
    start_time TEXT NOT NULL DEFAULT '',
    end_time TEXT NOT NULL DEFAULT '',
    time_zone TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT 'send',
    bypass_severity TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_ms INTEGER NOT NULL DEFAULT 0
);
