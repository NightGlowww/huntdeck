-- What HuntDeck knows of asking for test credentials, per scope entry (or
-- whole program: scope_id 'program'): how many sets the pool has left
-- (available, NULL when the platform doesn't say), whether the user's set
-- can be topped up, the program's inquiry and whether it was answered or a
-- request is pending (asked, asked_at; asked_with is what HuntDeck sent),
-- whether a set can be requested (requestable), and the last thing
-- HuntDeck did about the entry on its own or when asked (action: claimed,
-- answered, requested, none_left, needs_manual, failed; action_note says
-- why or what came of it).
ALTER TABLE test_credentials ADD COLUMN available INTEGER;
ALTER TABLE test_credentials ADD COLUMN top_up INTEGER NOT NULL DEFAULT 0;
ALTER TABLE test_credentials ADD COLUMN inquiry_id TEXT NOT NULL DEFAULT '';
ALTER TABLE test_credentials ADD COLUMN requestable INTEGER NOT NULL DEFAULT 0;
ALTER TABLE test_credentials ADD COLUMN asked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE test_credentials ADD COLUMN asked_at TEXT;
ALTER TABLE test_credentials ADD COLUMN asked_with TEXT NOT NULL DEFAULT '';
ALTER TABLE test_credentials ADD COLUMN action TEXT NOT NULL DEFAULT '';
ALTER TABLE test_credentials ADD COLUMN action_at TEXT;
ALTER TABLE test_credentials ADD COLUMN action_note TEXT NOT NULL DEFAULT '';
