-- device_field_defs on PostgreSQL: the fields an admin defines for devices
-- (package console/devicefields). The Go console added it; Node had no
-- such table. org_id is '' for a field of the whole server, else the
-- organization whose devices have it. field_key is set once. choices is
-- the JSON list of a choice field's values, [{"id":1,"label":"Gold"}], in
-- their order; next_choice is the id the next new value gets. Times are
-- milliseconds since 1970 (UTC).
CREATE TABLE IF NOT EXISTS device_field_defs (
    id BIGSERIAL PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    field_key TEXT NOT NULL,
    label TEXT NOT NULL,
    type TEXT NOT NULL,
    help TEXT NOT NULL DEFAULT '',
    default_value TEXT NOT NULL DEFAULT '',
    required BOOLEAN NOT NULL DEFAULT FALSE,
    restricted BOOLEAN NOT NULL DEFAULT FALSE,
    personal BOOLEAN NOT NULL DEFAULT FALSE,
    multiple BOOLEAN NOT NULL DEFAULT FALSE,
    choices TEXT NOT NULL DEFAULT '[]',
    next_choice BIGINT NOT NULL DEFAULT 1,
    position BIGINT NOT NULL DEFAULT 0,
    created_ms BIGINT NOT NULL DEFAULT 0,
    updated_ms BIGINT NOT NULL DEFAULT 0,
    UNIQUE (org_id, field_key)
);
