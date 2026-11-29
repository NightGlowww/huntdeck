package store

import (
	"testing"
	"time"
)

func TestEvaluationIncludesHackerOneResolvedAndAwardActivityBounties(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='USD'`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	for _, r := range []struct {
		report, action string
		amount         float64
	}{{"resolved-report", "resolved", 250}, {"award-report", "bounty", 150}} {
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,?,'2026-01-02T12:00:00Z',?,?,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, q.ids["acme"], r.report, r.action, r.amount); err != nil {
			t.Fatal(err)
		}
	}
	got, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", at.Truncate(24*time.Hour).Add(24*time.Hour), at.Truncate(24*time.Hour).Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got.USDByProgram[q.ids["acme"]] != 400 || !got.PaidPrograms[q.ids["acme"]] || got.PaidReports != 2 {
		t.Fatalf("HackerOne's shown rewards disappeared: %+v", got)
	}
}

func TestEvaluationDeduplicatesReportsBeforeWindowAndUsesLatestShownTotal(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='USD'`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	// The same report appears in both feeds. Totals are not independent payments.
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,'same-report','2026-01-02T00:00:00Z',150,'2026-01-02T00:00:00Z','2026-01-04T00:00:00Z')`, q.ids["acme"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,'same-report','2026-01-02T12:00:00Z','resolved',100,'2026-01-02T12:00:00Z','2026-01-03T00:00:00Z')`, q.ids["acme"]); err != nil {
		t.Fatal(err)
	}
	// Acceptance lies before the window. Resolution must not re-admit this report.
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,'old-report','2026-01-01T00:00:00Z',900,'2026-01-01T00:00:00Z','2026-01-02T00:00:00Z')`, q.ids["globex"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,'old-report','2026-01-02T12:00:00Z','resolved',900,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, q.ids["globex"]); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", at.Truncate(24*time.Hour).Add(24*time.Hour), at.Truncate(24*time.Hour).Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got.USDByProgram[q.ids["acme"]] != 150 || len(got.USDByProgram) != 1 || got.PaidReports != 1 || got.DuplicatesMerged != 2 || got.AcceptedReports != 1 || got.ResolvedReports != 0 {
		t.Fatalf("duplicate or later resolution altered the cohort: %+v", got)
	}
}

func TestEvaluationSeparatesBoundedDatesHiddenAmountsAndMissingCoverage(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='USD',accepted_since='2026-01-01T00:00:00Z',accepted_synced_at='2026-01-04T00:00:00Z',resolutions_synced_at='2026-01-04T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,'bounded-resolution','2026-01-02T12:00:00Z','swag',200,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, q.ids["acme"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO resolved_reports(program_id,report_id,resolved_at,action,bounty,first_seen_at,updated_at) VALUES (?,'hidden-award','2026-01-02T12:00:00Z','bounty',NULL,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, q.ids["globex"]); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", at.Truncate(24*time.Hour).Add(24*time.Hour), at.Truncate(24*time.Hour).Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got.ExcludedAmbiguousTimeReports != 1 || got.UnknownAmountReports != 1 || got.BountyActivityReports != 1 || got.PaidReports != 1 || got.PaidPrograms[q.ids["acme"]] || !got.PaidPrograms[q.ids["globex"]] || len(got.USDByProgram) != 0 {
		t.Fatalf("unknown dates or amounts became cash outcomes: %+v", got)
	}
	c := got.Coverage[q.ids["acme"]]
	if c == nil || !c.AcceptedWindowRecorded || !c.ResolutionHistoryRecorded || c.ObservedReports != 0 {
		t.Fatalf("feed markers/observations lost distinction: %+v", c)
	}
}

func TestEvaluationAcceptanceDayPrecisionRejectsPartialDayWindows(t *testing.T) {
	q := newQueueTest(t)
	from := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, window := range [][2]time.Time{{from, from.Add(12 * time.Hour)}, {from.Add(time.Hour), from.Add(25 * time.Hour)}} {
		if _, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", window[0], window[1]); err == nil {
			t.Fatal("partial acceptance day was treated as exact-hour ground truth")
		}
	}
}
