-- alert_rule_wazuh on SQLite: what an alert rule of the type wazuh_alert
-- matches in the alerts NeoDesk imports from Wazuh (package
-- console/alerts). The Go console added it; Node had no such rules. The
-- lists are kept as ",a,b," so a filter matches one whole name. devices
-- is a scope as a maintenance window takes it (device ids, group names,
-- group:, org:, tag:, site:), empty for every device. unlinked: the rule
-- matches alerts of agents linked to no device too; neodesk_events: it
-- matches alerts about NeoDesk's own events, which no rule does unless it
-- asks; open_ticket: an alert it sends opens a ticket on its device;
-- brake_per_hour: more alerts than that within an hour pause the rule.
-- The row goes with its rule.
CREATE TABLE IF NOT EXISTS alert_rule_wazuh (
    rule_id INTEGER PRIMARY KEY,
    min_level INTEGER NOT NULL DEFAULT 7,
    rule_groups TEXT NOT NULL DEFAULT '',
    rule_ids TEXT NOT NULL DEFAULT '',
    mitre TEXT NOT NULL DEFAULT '',
    devices TEXT NOT NULL DEFAULT '',
    connection_id TEXT NOT NULL DEFAULT '',
    unlinked INTEGER NOT NULL DEFAULT 0,
    neodesk_events INTEGER NOT NULL DEFAULT 0,
    open_ticket INTEGER NOT NULL DEFAULT 0,
    brake_per_hour INTEGER NOT NULL DEFAULT 60,
    FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE CASCADE
);
