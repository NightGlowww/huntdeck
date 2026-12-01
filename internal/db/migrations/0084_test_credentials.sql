-- Test credentials: the accounts a program hands out on its own systems
-- for some scope entries, and the set the user holds for each (read from
-- the platform when asked, and claimed only when asked). One row per
-- scope entry that hands them out or did. sealed holds the set's values
-- and notes, encrypted with the data directory's key (secretbox): never
-- plain text at rest, and never in seeds. changed_at is when the values
-- last changed (the program rotated them); gone_at when a set the user
-- held stopped being reported, or was revoked.
CREATE TABLE test_credentials (
    id            INTEGER PRIMARY KEY,
    program_id    INTEGER NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    scope_id      TEXT NOT NULL,
    scope         TEXT NOT NULL,
    offered       INTEGER NOT NULL DEFAULT 0,
    held          INTEGER NOT NULL DEFAULT 0,
    revoked       INTEGER NOT NULL DEFAULT 0,
    credential_id TEXT NOT NULL DEFAULT '',
    sealed        TEXT,
    inquiry       TEXT NOT NULL DEFAULT '',
    instructions  TEXT NOT NULL DEFAULT '',
    claimed_at    TEXT,
    first_seen_at TEXT NOT NULL,
    fetched_at    TEXT NOT NULL,
    changed_at    TEXT,
    gone_at       TEXT,
    UNIQUE (program_id, scope_id)
);

-- When each program's test credentials were last read from the platform,
-- and why the last read failed, if it did.
CREATE TABLE test_credential_reads (
    program_id INTEGER PRIMARY KEY REFERENCES programs (id) ON DELETE CASCADE,
    fetched_at TEXT NOT NULL,
    error      TEXT NOT NULL DEFAULT ''
);
