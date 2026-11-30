-- alert_rule_fields on PostgreSQL: the device field an alert rule of the
-- type date_field_within watches (package console/alerts). The Go console
-- added it; Node had no such rules. field_key names the date fields with
-- that key: the server's, or each organization's on its own
-- devices. The row goes with its rule.
CREATE TABLE IF NOT EXISTS alert_rule_fields (
    rule_id INTEGER PRIMARY KEY REFERENCES alert_rules(id) ON DELETE CASCADE,
    field_key TEXT NOT NULL
);
