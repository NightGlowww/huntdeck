-- Bugcrowd reports whose priority triage changed get their submitted
-- severity from the VRT entry the hunter picked, while the VRT is unchanged.
-- The reports read before that have none: clearing their change marker has
-- the next poll read each of them once more (at most 100 a run).
UPDATE my_reports SET marker = ''
	WHERE platform = 'bugcrowd' AND source = 'platform' AND severity_changed = 1 AND submitted_severity = '';
