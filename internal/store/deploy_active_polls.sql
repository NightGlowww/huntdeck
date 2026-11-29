-- Read-only operational census used by scripts/deploy-idle.py before recreation.
-- LatestRuns is not enough: normal polls and single-program refreshes have
-- independent leases, so a newer same-mode row can hide an older active poll.
SELECT COUNT(*) FROM poll_runs
WHERE status = 'running' OR finished_at IS NULL;
