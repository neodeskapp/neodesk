-- device_field_defs on SQLite: the fields an admin defines for devices
-- (package console/devicefields). The Go console added it; Node had no
-- such table. org_id is '' for a field of the whole server, else the
-- organization whose devices have it. field_key is set once. choices is
-- the JSON list of a choice field's values, [{"id":1,"label":"Gold"}], in
-- their order; next_choice is the id the next new value gets. Times are
-- milliseconds since 1970 (UTC).
CREATE TABLE IF NOT EXISTS device_field_defs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT '',
    field_key TEXT NOT NULL,
    label TEXT NOT NULL,
    type TEXT NOT NULL,
    help TEXT NOT NULL DEFAULT '',
    default_value TEXT NOT NULL DEFAULT '',
    required INTEGER NOT NULL DEFAULT 0,
    restricted INTEGER NOT NULL DEFAULT 0,
    personal INTEGER NOT NULL DEFAULT 0,
    multiple INTEGER NOT NULL DEFAULT 0,
    choices TEXT NOT NULL DEFAULT '[]',
    next_choice INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL DEFAULT 0,
    UNIQUE (org_id, field_key)
);
