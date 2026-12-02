CREATE TABLE IF NOT EXISTS companion_update_devices (
    device_id TEXT PRIMARY KEY,
    identity TEXT NOT NULL,
    cohort TEXT NOT NULL DEFAULT '' CHECK (cohort IN ('', 'pilot', 'production')),
    kind TEXT NOT NULL,
    bundle TEXT NOT NULL,
    version TEXT NOT NULL,
    platform TEXT NOT NULL,
    arch TEXT NOT NULL,
    format TEXT NOT NULL,
    rollout_protocol INTEGER NOT NULL,
    failed_manifest TEXT NOT NULL DEFAULT '',
    seen_at BIGINT NOT NULL
);
