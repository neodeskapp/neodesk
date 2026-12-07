-- An alert from another system (alert_history.source, external_id) is
-- raised once per rule: the same external id under the same rule is
-- refused, so a poll that runs again raises nothing twice.
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_history_external ON alert_history (rule_id, external_id) WHERE external_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_history_org ON alert_history (org_id) WHERE org_id IS NOT NULL;
-- A ticket an alert rule opened belongs to that alert and rule alone.
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_history_ticket ON alert_history (ticket_id) WHERE ticket_id IS NOT NULL;
