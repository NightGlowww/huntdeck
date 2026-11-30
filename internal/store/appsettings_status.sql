-- Run only after appsettings_table.sql reports one table. A read error is not
-- an uninitialized install and must never permit a legacy-password fallback.
SELECT
    (SELECT value FROM app_settings WHERE key = '__initialized__') AS initialized,
    (SELECT COUNT(*) FROM app_settings WHERE key <> '__initialized__') AS encrypted_values;
