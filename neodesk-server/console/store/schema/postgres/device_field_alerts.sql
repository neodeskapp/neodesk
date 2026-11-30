-- device_field_alerts on PostgreSQL: the date a rule of the type
-- date_field_within last raised an alert for, per device and field
-- (package console/alerts). The Go console added it. date_value is the
-- date as 2026-12-31: the device alerts again only for another date.
-- held is 1 while a maintenance window held that date's alert and it
-- wasn't sent yet. alerted_ms is when, in milliseconds since 1970 (UTC).
-- The rows go with their rule and their field.
CREATE TABLE IF NOT EXISTS device_field_alerts (
    rule_id INTEGER NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    field_id BIGINT NOT NULL REFERENCES device_field_defs(id) ON DELETE CASCADE,
    date_value TEXT NOT NULL,
    held INTEGER NOT NULL DEFAULT 0,
    alerted_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (rule_id, device_id, field_id)
);
CREATE INDEX IF NOT EXISTS idx_device_field_alerts_device ON device_field_alerts(device_id);
