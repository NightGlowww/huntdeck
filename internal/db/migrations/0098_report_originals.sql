-- What a platform shows about the report a duplicate duplicates
-- (platform.ReportOriginal): its severity and where that came from, its
-- CVSS score, when it was submitted and its state. duplicate_of (0074)
-- holds its ID. Never its title or text.
ALTER TABLE my_reports ADD COLUMN original_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN original_severity_from TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN original_cvss REAL;
ALTER TABLE my_reports ADD COLUMN original_submitted_at TEXT;
ALTER TABLE my_reports ADD COLUMN original_state TEXT NOT NULL DEFAULT '';

-- The duplicates read before have none: clearing their change marker has
-- the next polls read each once more (at most 100 a run a platform).
UPDATE my_reports SET marker = ''
	WHERE source = 'platform' AND state = 'duplicate' AND platform IN ('hackerone', 'bugcrowd', 'intigriti');
