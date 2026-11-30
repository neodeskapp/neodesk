-- device_field_presets on SQLite: a value an enrollment token presets for
-- one field (package console/devicefields). The Go console added it.
-- token_id is the id of the token in device_tokens, value the value in
-- its stored form (as in device_field_values). A computer that joins with
-- the token gets the value for every field without a value of its own.
-- The rows go with their field; a revoked token keeps its rows, which do
-- nothing after.
CREATE TABLE IF NOT EXISTS device_field_presets (
    token_id INTEGER NOT NULL,
    field_id INTEGER NOT NULL,
    value TEXT NOT NULL,
    updated_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (token_id, field_id),
    FOREIGN KEY (field_id) REFERENCES device_field_defs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_device_field_presets_field ON device_field_presets(field_id);
