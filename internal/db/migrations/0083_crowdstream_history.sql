-- Bugcrowd's CrowdStream lists a program's reports accepted in its window
-- (six months), then older ones that were disclosed, back to 2017, each
-- placed by its latest state: a report disclosed in the window sits among
-- the ones accepted then. before_window marks a report accepted before the
-- window it was read in: an older disclosure, kept (Paid lists its bounty)
-- but left out of the program's stats, which count the window only.
-- accepted_history_at is when a program's whole feed, older disclosures
-- included, was last read (NULL: never, so the next full polls read it).
ALTER TABLE accepted_reports ADD COLUMN before_window INTEGER NOT NULL DEFAULT 0;
ALTER TABLE programs ADD COLUMN accepted_history_at TEXT;
