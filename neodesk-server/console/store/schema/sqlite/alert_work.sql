-- alert_work on SQLite: what an alert raised from Wazuh still has to send
-- (package console/alerts), one row per step: its event, its ticket, the
-- ticket's event, an audit entry. A job of its own works through it; a
-- step that fails is tried again later (next_ms), and after its tries it
-- is marked failed (failed_ms) and kept for people to see. connection_id
-- is the Wazuh connection the alert came from ('' for none).
CREATE TABLE IF NOT EXISTS alert_work (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    body TEXT NOT NULL,
    connection_id TEXT NOT NULL DEFAULT '',
    tries INTEGER NOT NULL DEFAULT 0,
    next_ms INTEGER NOT NULL DEFAULT 0,
    failed_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_work_due ON alert_work (failed_ms, next_ms, id);
CREATE INDEX IF NOT EXISTS idx_alert_work_connection ON alert_work (connection_id, failed_ms);
