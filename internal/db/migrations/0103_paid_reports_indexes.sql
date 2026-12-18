CREATE INDEX IF NOT EXISTS resolved_reports_paid
    ON resolved_reports (resolved_at DESC, program_id, report_id, bounty, action, submitted_at, reporter)
    WHERE bounty > 0 OR (bounty IS NULL AND action = 'bounty');
CREATE INDEX IF NOT EXISTS accepted_reports_paid
    ON accepted_reports (accepted_at DESC, program_id, report_id, bounty, priority, submitted_at, reporter)
    WHERE bounty > 0;
