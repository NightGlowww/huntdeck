-- Weak activity is a separate observation, never a dated decision.
ALTER TABLE my_reports ADD COLUMN post_closure_at TEXT;
ALTER TABLE my_reports ADD COLUMN post_closure_reason TEXT NOT NULL DEFAULT '';

-- These rows were synthesized by HuntDeck from a changed list timestamp.
-- Preserve their date and origin, and leave platform-native events intact.
UPDATE my_report_events SET kind='activity'
 WHERE origin='listing_activity' AND kind='reopened';
