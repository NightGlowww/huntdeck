-- Decision evidence belongs to a report, never to the public starter seed.
ALTER TABLE my_reports ADD COLUMN decision_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE my_reports ADD COLUMN first_rejected_at TEXT;
ALTER TABLE my_reports ADD COLUMN reopened_at TEXT;
ALTER TABLE my_reports ADD COLUMN reopened_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN reopened_source TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN last_decision_at TEXT;
ALTER TABLE my_reports ADD COLUMN decision_source TEXT NOT NULL DEFAULT '';
ALTER TABLE my_reports ADD COLUMN rejected_again_at TEXT;
ALTER TABLE my_reports ADD COLUMN first_reopened_at TEXT;
ALTER TABLE my_reports ADD COLUMN first_rejected_again_at TEXT;
ALTER TABLE my_report_events ADD COLUMN origin TEXT NOT NULL DEFAULT '';
ALTER TABLE my_report_events ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]';

-- Old GObugfree HTML events without a destination used the current state.
-- Their markers are refreshed within the ordinary detail budget. Do not
-- turn those legacy rows into new decisions before a fresh detail arrives.
UPDATE my_reports SET marker='' WHERE platform='gobugfree' AND source='platform' AND detail_at IS NOT NULL;

CREATE TABLE my_report_retests (
    report_id INTEGER NOT NULL REFERENCES my_reports(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK(revision > 0),
    recorded_at TEXT NOT NULL,
    retest_status TEXT NOT NULL,
    last_retested_at TEXT,
    retest_outcome TEXT NOT NULL DEFAULT '',
    artex_finding_id TEXT NOT NULL DEFAULT '',
    artex_task_id TEXT NOT NULL DEFAULT '',
    target_version TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    blocked_reason TEXT NOT NULL DEFAULT '',
    hours_spent REAL,
    result_summary TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(report_id, revision)
) STRICT;

CREATE TABLE my_report_versions (
    report_id INTEGER NOT NULL REFERENCES my_reports(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK(version > 0),
    observed_at TEXT NOT NULL,
    body TEXT NOT NULL,
    poc TEXT NOT NULL,
    impact TEXT NOT NULL,
    PRIMARY KEY(report_id,version)
) STRICT;

INSERT INTO my_report_versions(report_id,version,observed_at,body,poc,impact)
    SELECT id,1,body_synced_at,body,poc,impact FROM my_reports
    WHERE body_synced_at IS NOT NULL AND (body<>'' OR poc<>'' OR impact<>'');

-- Preserve earlier official explanations separately from the current
-- snapshot. Observation time and a dated platform decision are different.
CREATE TABLE my_report_rejections (
    report_id INTEGER NOT NULL REFERENCES my_reports(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    decision_at TEXT,
    category TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY(report_id,revision)
) STRICT;
INSERT INTO my_report_rejections(report_id,revision,observed_at,category,reason)
    SELECT id,1,detail_at,COALESCE(json_extract(raw,'$.rejectionCategory'),''),COALESCE(json_extract(raw,'$.rejectionReason'),'')
    FROM my_reports WHERE platform='gobugfree' AND detail_at IS NOT NULL AND json_valid(raw)
    AND (COALESCE(json_extract(raw,'$.rejectionCategory'),'')<>'' OR COALESCE(json_extract(raw,'$.rejectionReason'),'')<>'');
