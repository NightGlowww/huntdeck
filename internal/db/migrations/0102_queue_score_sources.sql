-- Live chart scores can change again after the last queue build of a UTC
-- day. Keep that build's inputs separately, including a genuine empty run.
-- Nothing can reconstruct overwritten scores from the old metadata alone.
CREATE TABLE queue_score_sources (
    day              TEXT PRIMARY KEY,
    queue_generation INTEGER NOT NULL CHECK (queue_generation > 0),
    generation       INTEGER NOT NULL CHECK (generation > 0),
    computed_at      TEXT NOT NULL,
    model            TEXT NOT NULL,
    preset           TEXT NOT NULL,
    row_count        INTEGER NOT NULL CHECK (row_count >= 0)
) STRICT;

CREATE TABLE queue_score_inputs (
    day        TEXT NOT NULL REFERENCES queue_score_sources(day) ON DELETE CASCADE,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    score      REAL NOT NULL,
    fresh      REAL NOT NULL,
    gate       TEXT,
    currency   TEXT,
    PRIMARY KEY (day, program_id)
) STRICT, WITHOUT ROWID;
