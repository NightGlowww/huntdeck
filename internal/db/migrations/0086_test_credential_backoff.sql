-- Backing off from claims that don't work: tries counts the claims in a
-- row that got no set (the pool empty, or the platform refused), since
-- tries_since; after a week of daily tries HuntDeck stops asking on its own
-- (gave_up_at) until the platform shows something new or the user asks.
ALTER TABLE test_credentials ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE test_credentials ADD COLUMN tries_since TEXT;
ALTER TABLE test_credentials ADD COLUMN gave_up_at TEXT;
