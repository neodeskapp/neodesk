-- maintenance_alert_marks on PostgreSQL: the alerts of alert_history that were not sent: held
-- by a maintenance window (kind 'window') or recorded in a rule's quiet
-- hours (kind 'quiet', sent later in one summary unless the rule drops
-- them). The Go console added it.
CREATE TABLE IF NOT EXISTS maintenance_alert_marks (
    alert_id BIGINT PRIMARY KEY,
    kind TEXT NOT NULL,
    rule_id BIGINT NOT NULL DEFAULT 0,
    device_id TEXT NOT NULL DEFAULT '',
    window_id TEXT NOT NULL DEFAULT '',
    window_name TEXT NOT NULL DEFAULT '',
    created_ms BIGINT NOT NULL DEFAULT 0,
    summary_claim TEXT NOT NULL DEFAULT '',
    summarized_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_maintenance_alert_marks_window ON maintenance_alert_marks (window_id);
CREATE INDEX IF NOT EXISTS idx_maintenance_alert_marks_rule ON maintenance_alert_marks (rule_id, kind, summarized_ms);
