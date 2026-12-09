-- Encrypted per-platform account notes and recovery backup codes.
CREATE TABLE IF NOT EXISTS account_notes (
    platform TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
