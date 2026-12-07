-- Repair initial-batch scope entries that were falsely dated as added when
-- HuntDeck first saw a populated scope after an empty initial sync or an
-- unauthenticated-to-authenticated transition. Entries in a program's earliest
-- stored batch without a platform date that still carry added_at = first_seen_at
-- and added_bound = 0 lose their fake initial scope_added changes, keep added_at
-- honestly marked as an upper bound (added_bound = 1), and programs.scope_changed_at
-- is recomputed.
CREATE TEMP TABLE initial_scope_repair (
    id            INTEGER PRIMARY KEY,
    first_seen_at TEXT NOT NULL
) STRICT;

INSERT INTO initial_scope_repair (id, first_seen_at)
SELECT id, first_seen_at
FROM scope_entries
WHERE platform_created_at IS NULL
  AND added_bound = 0
  AND added_at IS NOT NULL
  AND added_at = first_seen_at
  AND first_seen_at = (
      SELECT MIN(e2.first_seen_at)
      FROM scope_entries e2
      WHERE e2.program_id = scope_entries.program_id
  );

DELETE FROM changes
WHERE kind = 'scope_added'
  AND old_value = ''
  AND scope_entry_id IN (SELECT id FROM initial_scope_repair)
  AND occurred_at = (SELECT first_seen_at FROM initial_scope_repair WHERE id = changes.scope_entry_id);

UPDATE scope_entries
SET added_bound = 1
WHERE id IN (SELECT id FROM initial_scope_repair);

DROP TABLE initial_scope_repair;

UPDATE programs SET scope_changed_at = (SELECT MAX(at) FROM (
    SELECT MAX(c.occurred_at) AS at FROM changes c
        WHERE c.program_id = programs.id AND c.kind IN ('scope_added', 'scope_removed', 'scope_updated')
    UNION ALL SELECT MAX(e.added_at) FROM scope_entries e WHERE e.program_id = programs.id AND e.added_bound = 0
    UNION ALL SELECT MAX(e.removed_at) FROM scope_entries e WHERE e.program_id = programs.id));
