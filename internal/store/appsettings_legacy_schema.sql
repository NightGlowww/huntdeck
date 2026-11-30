-- Read-only upgrade bridge contract. Managed application configuration starts
-- at migration 0081: a missing/damaged table at that schema must not resurrect
-- environment credentials. Missing/empty migration history is not proof of an
-- older installation either.
SELECT MAX(version) AS schema_version,
       CASE WHEN MAX(version) BETWEEN 1 AND 80 THEN 1 ELSE 0 END AS legacy_allowed
FROM schema_migrations;
