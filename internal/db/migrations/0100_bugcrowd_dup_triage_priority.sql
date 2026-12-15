-- Bugcrowd duplicates whose original's VRT entry has no single default
-- priority take the priority triage set as it marked them: read those
-- again once (at most 100 a run).
UPDATE my_reports SET marker = ''
	WHERE source = 'platform' AND platform = 'bugcrowd' AND state = 'duplicate' AND original_severity = '';
