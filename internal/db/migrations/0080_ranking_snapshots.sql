-- Daily charts predate auditable ranking snapshots. Keep them, but NULL gate
-- and absent provenance must not be treated as point-in-time evidence.
ALTER TABLE hunt_scores ADD COLUMN gate TEXT;
ALTER TABLE hunt_scores ADD COLUMN currency TEXT;
CREATE INDEX hunt_scores_day ON hunt_scores(day);

CREATE TABLE ranking_snapshots (
    kind          TEXT NOT NULL CHECK(kind IN ('huntscore', 'huntqueue')),
    day           TEXT NOT NULL,
    computed_at   TEXT NOT NULL,
    model         TEXT NOT NULL,
    preset        TEXT NOT NULL DEFAULT '',
    source_model  TEXT NOT NULL DEFAULT '',
    generation    INTEGER NOT NULL DEFAULT 1 CHECK(generation > 0),
    source_day    TEXT NOT NULL DEFAULT '',
    source_generation INTEGER NOT NULL DEFAULT 0 CHECK(source_generation >= 0),
    source_computed_at TEXT,
    row_count     INTEGER NOT NULL CHECK(row_count >= 0),
    PRIMARY KEY (kind, day)
) STRICT;
