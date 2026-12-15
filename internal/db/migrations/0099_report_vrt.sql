-- What Bugcrowd shows of a duplicate's original besides its date and
-- priority (0098): its title, its VRT entry's last part and its target.
ALTER TABLE my_reports ADD COLUMN original_title TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN original_vrt TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN original_target TEXT NOT NULL DEFAULT '';

-- A Bugcrowd report's VRT entry when submitted and now, and the severity
-- each gives (platform.ReportVRT).
ALTER TABLE my_reports ADD COLUMN submitted_vrt TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN submitted_vrt_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN vrt TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN vrt_severity TEXT NOT NULL DEFAULT '';

-- Bugcrowd's duplicates are read once more for them (at most 100 a run).
UPDATE my_reports SET marker = '' WHERE source = 'platform' AND state = 'duplicate' AND platform = 'bugcrowd';
