-- device_field_values on SQLite: one device's value of one field (package
-- console/devicefields). The Go console added it. value is the value in
-- its stored form: the text, a number as Go formats it, a date as
-- 2026-12-31, yes/no as true or false, a choice as the ids of its values
-- joined by commas. value_num makes filters and sorting compare as
-- numbers: the number, a date's days since 1970, 1 or 0 for yes/no, a
-- single choice's id; NULL for text. updated_by_id is the account that
-- set it (NULL for the server: enrollment, import by a token without an
-- account). The rows go with their field.
CREATE TABLE IF NOT EXISTS device_field_values (
    field_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    value TEXT NOT NULL,
    value_num REAL,
    updated_ms INTEGER NOT NULL DEFAULT 0,
    updated_by_id INTEGER,
    PRIMARY KEY (field_id, device_id),
    FOREIGN KEY (field_id) REFERENCES device_field_defs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_device_field_values_num ON device_field_values(field_id, value_num);
CREATE INDEX IF NOT EXISTS idx_device_field_values_device ON device_field_values(device_id);
