-- alert_rule_fields on SQLite: the device field an alert rule of the type
-- date_field_within watches (package console/alerts). The Go console
-- added it; Node had no such rules. field_key names the date fields with
-- that key: the server's, or each organization's on its own
-- devices. The row goes with its rule.
CREATE TABLE IF NOT EXISTS alert_rule_fields (
    rule_id INTEGER PRIMARY KEY,
    field_key TEXT NOT NULL,
    FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE CASCADE
);
