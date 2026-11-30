-- Read-only deployment probe: absence explicitly identifies a pre-migration DB.
SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'app_settings';
