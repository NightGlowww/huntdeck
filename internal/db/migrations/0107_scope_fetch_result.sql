-- A failed download is not a successful empty snapshot. Never store
-- upstream error text here. The last successful timestamps stay intact.
ALTER TABLE programs ADD COLUMN scope_failed_at TEXT;
