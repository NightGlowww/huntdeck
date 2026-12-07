-- Sync report reply/comment bodies, authors, roles and external IDs on timeline
-- events (write-ups, PoCs and internal notes stay excluded).
ALTER TABLE my_report_events ADD COLUMN author TEXT NOT NULL DEFAULT '';
ALTER TABLE my_report_events ADD COLUMN author_role TEXT NOT NULL DEFAULT '';
ALTER TABLE my_report_events ADD COLUMN body TEXT NOT NULL DEFAULT '';
ALTER TABLE my_report_events ADD COLUMN external_id TEXT NOT NULL DEFAULT '';

-- Backfill event bodies on existing detailed platform reports on the next sync,
-- keeping detail_at non-NULL so re-reading details emits no duplicate notices.
UPDATE my_reports SET marker = '' WHERE source = 'platform' AND detail_at IS NOT NULL;
