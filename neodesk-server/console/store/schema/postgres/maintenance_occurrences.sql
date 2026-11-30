-- maintenance_occurrences on PostgreSQL: one row per time a maintenance window ran: when it
-- started and ended, and whether its start and end were announced (audit
-- entry and integration event, once in a cluster). The Go console added it.
CREATE TABLE IF NOT EXISTS maintenance_occurrences (
    window_id TEXT NOT NULL,
    start_ms BIGINT NOT NULL,
    end_ms BIGINT NOT NULL DEFAULT 0,
    started_ms BIGINT NOT NULL DEFAULT 0,
    ended_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (window_id, start_ms)
);
