-- Repair two historical fake-freshness patterns without altering private
-- program visibility history:
--
-- A) Programs whose earliest stored batch was out-of-scope only, followed later
--    by their first undated in-scope batch (added_at = first_seen_at,
--    added_bound = 0). Those initial in-scope entries get added_bound = 1 and
--    their fake scope_added changes are removed.
-- B) Same-timestamp historical rekey twins where an entry was removed at the
--    exact timestamp a normalized-identical entry appeared without a platform
--    date: restore the prior added_at/added_bound and remove the paired fake
--    scope_added and scope_removed changes.

CREATE TEMP TABLE first_in_scope_repair (
    id            INTEGER PRIMARY KEY,
    first_seen_at TEXT NOT NULL
) STRICT;

INSERT INTO first_in_scope_repair (id, first_seen_at)
SELECT id, first_seen_at
FROM scope_entries
WHERE in_scope = 1
  AND platform_created_at IS NULL
  AND added_bound = 0
  AND added_at IS NOT NULL
  AND added_at = first_seen_at
  AND first_seen_at = (
      SELECT MIN(e2.first_seen_at)
      FROM scope_entries e2
      WHERE e2.program_id = scope_entries.program_id
        AND e2.in_scope = 1
  )
  AND first_seen_at > (
      SELECT MIN(e3.first_seen_at)
      FROM scope_entries e3
      WHERE e3.program_id = scope_entries.program_id
  );

DELETE FROM changes
WHERE kind = 'scope_added'
  AND old_value = ''
  AND scope_entry_id IN (SELECT id FROM first_in_scope_repair)
  AND occurred_at = (SELECT first_seen_at FROM first_in_scope_repair WHERE id = changes.scope_entry_id);

UPDATE scope_entries
SET added_bound = 1
WHERE id IN (SELECT id FROM first_in_scope_repair);

DROP TABLE first_in_scope_repair;

CREATE TEMP TABLE rekey_repair (
    live_id      INTEGER PRIMARY KEY,
    live_seen_at TEXT NOT NULL,
    old_id       INTEGER NOT NULL,
    old_added_at TEXT,
    old_bound    INTEGER NOT NULL
) STRICT;

INSERT INTO rekey_repair (live_id, live_seen_at, old_id, old_added_at, old_bound)
SELECT
    e.id,
    e.first_seen_at,
    MIN(old.id),
    MIN(old.added_at),
    MIN(CASE WHEN old.added_at IS NULL THEN 1 ELSE old.added_bound END)
FROM scope_entries e
JOIN scope_entries old
  ON old.program_id = e.program_id
 AND old.in_scope = e.in_scope
 AND old.removed_at = e.first_seen_at
 AND LOWER(REPLACE(REPLACE(RTRIM(old.identifier, '/'), 'https://', ''), 'http://', ''))
   = LOWER(REPLACE(REPLACE(RTRIM(e.identifier, '/'), 'https://', ''), 'http://', ''))
WHERE e.removed_at IS NULL
  AND e.platform_created_at IS NULL
  AND e.added_bound = 0
  AND e.added_at IS NOT NULL
  AND e.added_at = e.first_seen_at
GROUP BY e.id
HAVING COUNT(*) = 1
   AND (
       SELECT COUNT(*)
       FROM scope_entries e2
       WHERE e2.program_id = e.program_id
         AND e2.in_scope = e.in_scope
         AND e2.removed_at IS NULL
         AND e2.first_seen_at = e.first_seen_at
         AND LOWER(REPLACE(REPLACE(RTRIM(e2.identifier, '/'), 'https://', ''), 'http://', ''))
           = LOWER(REPLACE(REPLACE(RTRIM(e.identifier, '/'), 'https://', ''), 'http://', ''))
   ) = 1;

UPDATE scope_entries
SET added_at = (SELECT old_added_at FROM rekey_repair WHERE live_id = scope_entries.id),
    added_bound = (SELECT old_bound FROM rekey_repair WHERE live_id = scope_entries.id)
WHERE id IN (SELECT live_id FROM rekey_repair);

DELETE FROM changes
WHERE kind = 'scope_added'
  AND old_value = ''
  AND scope_entry_id IN (SELECT live_id FROM rekey_repair)
  AND occurred_at = (SELECT live_seen_at FROM rekey_repair WHERE live_id = changes.scope_entry_id);

DELETE FROM changes
WHERE kind = 'scope_removed'
  AND scope_entry_id IN (SELECT old_id FROM rekey_repair)
  AND occurred_at = (SELECT live_seen_at FROM rekey_repair WHERE old_id = changes.scope_entry_id);

DROP TABLE rekey_repair;

UPDATE programs SET scope_changed_at = (SELECT MAX(at) FROM (
    SELECT MAX(c.occurred_at) AS at FROM changes c
        WHERE c.program_id = programs.id AND c.kind IN ('scope_added', 'scope_removed', 'scope_updated')
    UNION ALL SELECT MAX(e.added_at) FROM scope_entries e WHERE e.program_id = programs.id AND e.added_bound = 0
    UNION ALL SELECT MAX(e.removed_at) FROM scope_entries e WHERE e.program_id = programs.id));
