package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// EvaluationProgramCoverage describes the observations and existing feed
// markers, not certified complete outcomes. accepted_since can come from the
// oldest listed report; a full-fetch timestamp does not retain window continuity,
// truncation or hidden-report/amount visibility. No absence here is a zero label.
type EvaluationProgramCoverage struct {
	Platform                                             string
	AcceptedSince, AcceptedSyncedAt, ResolutionsSyncedAt time.Time
	AcceptedWindowRecorded, ResolutionHistoryRecorded    bool
	ObservedReports, RewardedReports                     int
}

// EvaluationOutcome is a positive-observation proxy in the historical eligible
// universe. Events use acceptance dates, exact resolution actions, or explicit
// bounty-activity timestamps (not a guessed resolution date). Shown totals may
// be updated later and are not payments known to occur inside this window.
// A missing PaidPrograms entry is UNKNOWN, never a negative/zero-return label.
// Monetary conversions use the program currency saved at the ranking cut.
type EvaluationOutcome struct {
	USDByProgram                                            map[int64]float64
	PaidPrograms                                            map[int64]bool
	Coverage                                                map[int64]*EvaluationProgramCoverage
	ObservedReports, PaidReports, UnknownAmountReports      int
	AcceptedReports, ResolvedReports, BountyActivityReports int
	ExcludedCurrencyReports, ExcludedInvalidReports         int
	ExcludedAmbiguousTimeReports, DuplicatesMerged          int
}

func (s *Store) EvaluationBounties(ctx context.Context, day string, from, to time.Time) (EvaluationOutcome, error) {
	out := EvaluationOutcome{USDByProgram: map[int64]float64{}, PaidPrograms: map[int64]bool{}}
	if !to.After(from) || !from.Equal(from.UTC().Truncate(24*time.Hour)) || !to.Equal(to.UTC().Truncate(24*time.Hour)) {
		return out, fmt.Errorf("evaluation bounties: outcome windows must span positive whole UTC days (acceptance dates can have day precision)")
	}
	var err error
	out.Coverage, err = s.evaluationCoverage(ctx, day, from, to)
	if err != nil {
		return out, err
	}
	// Candidate selection may match either source's timestamp, but both complete
	// records are joined BEFORE choosing the canonical event. Otherwise an old
	// accepted report would acquire a second outcome when it is resolved later.
	const query = `WITH inputs AS (` + evaluationScoresForDay + `),
 eligible AS (SELECT program_id,currency FROM inputs WHERE gate=''),
 candidate_reports AS (
 SELECT a.program_id,a.report_id FROM accepted_reports a JOIN eligible e ON e.program_id=a.program_id
 WHERE julianday(a.accepted_at)>=julianday(?2) AND julianday(a.accepted_at)<julianday(?3)
 UNION
 SELECT r.program_id,r.report_id FROM resolved_reports r JOIN eligible e ON e.program_id=r.program_id
 WHERE julianday(r.resolved_at)>=julianday(?2) AND julianday(r.resolved_at)<julianday(?3))
 SELECT c.program_id,COALESCE(e.currency,''),a.accepted_at,r.resolved_at,COALESCE(r.action,''),
 CASE WHEN a.bounty IS NOT NULL AND (r.bounty IS NULL OR
 COALESCE(julianday(a.updated_at),0)>=COALESCE(julianday(r.updated_at),0)) THEN a.bounty ELSE r.bounty END,
 a.program_id IS NOT NULL AND r.program_id IS NOT NULL
 FROM candidate_reports c JOIN eligible e ON e.program_id=c.program_id
 LEFT JOIN accepted_reports a ON a.program_id=c.program_id AND a.report_id=c.report_id
 LEFT JOIN resolved_reports r ON r.program_id=c.program_id AND r.report_id=c.report_id
 ORDER BY c.program_id,c.report_id`
	rows, err := s.db.R.QueryContext(ctx, query, day, ts(from), ts(to))
	if err != nil {
		return out, fmt.Errorf("evaluation outcomes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var totalUSD float64
	for rows.Next() {
		var id int64
		var currency, action string
		var accepted, resolved sql.NullString
		var amount sql.NullFloat64
		var duplicate bool
		if err := rows.Scan(&id, &currency, &accepted, &resolved, &action, &amount, &duplicate); err != nil {
			return out, err
		}
		if duplicate {
			out.DuplicatesMerged++
		}
		event, source := evaluationEvent(accepted, resolved, action)
		if event.IsZero() || source == "" {
			out.ExcludedAmbiguousTimeReports++
			continue
		}
		if event.Before(from) || !event.Before(to) {
			continue
		}
		coverage := out.Coverage[id]
		if coverage == nil {
			return out, fmt.Errorf("evaluation outcomes: program missing from captured universe")
		}
		out.ObservedReports++
		coverage.ObservedReports++
		switch source {
		case "accepted":
			out.AcceptedReports++
		case "resolved":
			out.ResolvedReports++
		case "bounty_activity":
			out.BountyActivityReports++
		}
		if !amount.Valid {
			out.UnknownAmountReports++
			if action == platform.ActionBounty {
				out.PaidReports++
				out.PaidPrograms[id] = true
				coverage.RewardedReports++
			}
			continue
		}
		if math.IsNaN(amount.Float64) || math.IsInf(amount.Float64, 0) || amount.Float64 < 0 {
			out.ExcludedInvalidReports++
			continue
		}
		if amount.Float64 == 0 {
			continue
		} // one shown zero does not establish a program-level negative
		out.PaidReports++
		out.PaidPrograms[id] = true
		coverage.RewardedReports++
		converted, known := USDValue(amount.Float64, currency)
		if !known {
			out.ExcludedCurrencyReports++
			continue
		}
		totalUSD += converted
		if math.IsNaN(totalUSD) || math.IsInf(totalUSD, 0) {
			return out, fmt.Errorf("evaluation outcomes: amount overflow")
		}
		out.USDByProgram[id] += converted
	}
	return out, rows.Err()
}

// Acceptance is the canonical event when it is known, even if it falls outside
// the requested window. A bounty action timestamps that public activity only;
// swag and other "resolved by then" evidence do not supply an eligible date.
func evaluationEvent(accepted, resolved sql.NullString, action string) (time.Time, string) {
	if accepted.Valid {
		return parseEvaluationTime(accepted.String), "accepted"
	}
	switch action {
	case platform.ActionResolved:
		return parseEvaluationTime(resolved.String), "resolved"
	case platform.ActionBounty:
		return parseEvaluationTime(resolved.String), "bounty_activity"
	}
	return time.Time{}, ""
}

func parseEvaluationTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	t, _ := time.Parse(time.DateOnly, s)
	return t
}

func (s *Store) evaluationCoverage(ctx context.Context, day string, from, to time.Time) (map[int64]*EvaluationProgramCoverage, error) {
	out := map[int64]*EvaluationProgramCoverage{}
	rows, err := s.db.R.QueryContext(ctx, `WITH inputs AS (`+evaluationScoresForDay+`)
 SELECT h.program_id,p.platform,p.accepted_since,p.accepted_synced_at,p.resolutions_synced_at
 FROM inputs h JOIN programs p ON p.id=h.program_id WHERE h.gate='' ORDER BY h.program_id`, day)
	if err != nil {
		return nil, fmt.Errorf("evaluation coverage: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var platformName string
		var since, accepted, resolutions sql.NullString
		if err := rows.Scan(&id, &platformName, &since, &accepted, &resolutions); err != nil {
			return nil, err
		}
		c := &EvaluationProgramCoverage{Platform: platformName, AcceptedSince: parseEvaluationTime(since.String), AcceptedSyncedAt: parseEvaluationTime(accepted.String), ResolutionsSyncedAt: parseEvaluationTime(resolutions.String)}
		c.AcceptedWindowRecorded = !c.AcceptedSince.IsZero() && !c.AcceptedSyncedAt.IsZero() && !c.AcceptedSince.After(from) && !c.AcceptedSyncedAt.Before(to)
		c.ResolutionHistoryRecorded = !c.ResolutionsSyncedAt.IsZero() && !c.ResolutionsSyncedAt.Before(to)
		out[id] = c
	}
	return out, rows.Err()
}
