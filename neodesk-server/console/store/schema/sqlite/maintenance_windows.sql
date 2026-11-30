-- maintenance_windows on SQLite: the maintenance windows: times when the alerts of a set of
-- devices are held (package console/maintenance). The Go console added it;
-- Node had no such table. Times are milliseconds since 1970 (UTC).
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '',
    schedule TEXT NOT NULL DEFAULT 'once',
    start_ms INTEGER NOT NULL DEFAULT 0,
    end_ms INTEGER NOT NULL DEFAULT 0,
    days TEXT NOT NULL DEFAULT '',
    start_time TEXT NOT NULL DEFAULT '',
    duration_min INTEGER NOT NULL DEFAULT 0,
    cron TEXT NOT NULL DEFAULT '',
    time_zone TEXT NOT NULL DEFAULT '',
    grace_min INTEGER NOT NULL DEFAULT 15,
    source TEXT NOT NULL DEFAULT '',
    fleet_task_id TEXT NOT NULL DEFAULT '',
    cut_from_ms INTEGER NOT NULL DEFAULT 0,
    cut_to_ms INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    created_by_id INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL DEFAULT 0
);
