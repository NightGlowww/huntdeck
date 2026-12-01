-- A disclosed report's timeline, which the platform shows once a report is
-- public (HackerOne): when it was first resolved, when its first bounty was
-- awarded and how many were (bonuses count), read once per report.
-- Hacktivity only dates a disclosed report by its disclosure, which can be
-- years after it was paid. timeline_at is when the timeline was read (NULL:
-- not yet); a report the platform no longer shows is marked read too.
ALTER TABLE disclosed_reports ADD COLUMN resolved_at TEXT;
ALTER TABLE disclosed_reports ADD COLUMN bounty_awarded_at TEXT;
ALTER TABLE disclosed_reports ADD COLUMN bounties_awarded INTEGER NOT NULL DEFAULT 0;
ALTER TABLE disclosed_reports ADD COLUMN timeline_at TEXT;
CREATE INDEX disclosed_reports_timeline_due ON disclosed_reports (disclosed_at) WHERE timeline_at IS NULL;
