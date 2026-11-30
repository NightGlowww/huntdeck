-- Application-owned settings supersede legacy environment overlays. Values are
-- encrypted by the application before writes; __initialized__ is a non-secret
-- version marker committed atomically with the first import.
CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
