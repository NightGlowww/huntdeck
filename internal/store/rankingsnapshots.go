package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// DefaultEvaluationHorizon follows the design's 90-day outcome window. It is
// not a claim that this many days or eight overlapping cuts validate a model.
const DefaultEvaluationHorizon = 90 * 24 * time.Hour

// RankingModels selects the revisions being compared. History from other
// revisions remains readable, but cannot establish the current models' quality.
type RankingModels struct{ HuntScore, HuntQueue, Preset string }

// RankingSnapshot records what was actually computed, including an empty run.
// Queue presets/source model name the HuntScore input used for that rebuild.
type RankingSnapshot struct {
	Kind, Day                  string
	ComputedAt                 time.Time
	Model, Preset, SourceModel string
	Rows                       int
	Generation                 int64
	SourceDay                  string
	SourceGeneration           int64
	SourceComputedAt           time.Time
}

func saveRankingSnapshot(ctx context.Context, tx *Tx, m RankingSnapshot) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO ranking_snapshots
 (kind,day,computed_at,model,preset,source_model,row_count,source_day,source_generation,source_computed_at)
 VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,day) DO UPDATE SET
 computed_at=excluded.computed_at,model=excluded.model,preset=excluded.preset,
 source_model=excluded.source_model,row_count=excluded.row_count,
 generation=ranking_snapshots.generation+1,source_day=excluded.source_day,
 source_generation=excluded.source_generation,source_computed_at=excluded.source_computed_at`,
		m.Kind, m.Day, ts(m.ComputedAt), m.Model, m.Preset, m.SourceModel, m.Rows, m.SourceDay, m.SourceGeneration, nullableSnapshotTime(m.SourceComputedAt))
	return err
}

func nullableSnapshotTime(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return ts(at)
}

// RankingCut.State is one of ready, immature, legacy, unpaired or incompatible.
// Outcomes start the following UTC day, strictly after all observations in the
// recorded day; a late-day score cannot receive credit for that morning's bounty.
type RankingCut struct {
	Day                  string
	Start, End           time.Time
	State                string
	HuntScore, HuntQueue *RankingSnapshot
}

// RankingEvaluation is descriptive history availability, never a passed
// validation gate. The UI must keep an "unvalidated" statement even with many
// mature daily cuts: overlapping windows are not independent experiments.
type RankingEvaluation struct {
	ScoreDays, QueueDays, PairedDays                         int
	LegacyDays, UnpairedDays, IncompatibleDays, ImmatureDays int
	MatureCuts                                               int
	LastCapture, NextMatureAt                                time.Time
	Horizon                                                  time.Duration
	Models                                                   RankingModels
	Cuts                                                     []RankingCut
}

// RankingEvaluationStatus is shared by the CLI and the queue's evidence status.
// A read failure returns an error rather than a fabricated zero-history result.
func (s *Store) RankingEvaluationStatus(ctx context.Context, now time.Time, horizon time.Duration, models RankingModels) (RankingEvaluation, error) {
	out := RankingEvaluation{Horizon: horizon, Models: models}
	if horizon <= 0 {
		return out, fmt.Errorf("ranking evaluation: horizon must be positive")
	}
	// Use the score run preserved with each queue. For dates before capture
	// began, the last chart run must still match every source field below.
	// Aggregate the chart first so the exclusion runs once per UTC day.
	const query = `WITH h AS (
 SELECT day,computed_at,model,preset,'' AS source_model,row_count,generation,queue_generation FROM queue_score_sources
 UNION ALL
 SELECT day,computed_at,model,preset,source_model,row_count,generation,NULL FROM ranking_snapshots
 WHERE kind='huntscore' AND day NOT IN (SELECT day FROM queue_score_sources)),
 chart AS (SELECT day,COUNT(*) AS n,COUNT(*)-COUNT(gate) AS unknown_gate FROM hunt_scores GROUP BY day),
 hs AS (
 SELECT day,COUNT(*) AS n,COUNT(*)-COUNT(gate) AS unknown_gate FROM queue_score_inputs GROUP BY day
 UNION ALL
 SELECT day,n,unknown_gate FROM chart WHERE day NOT IN (SELECT day FROM queue_score_sources)),
 qs AS (SELECT day, COUNT(*) AS n FROM queue_scores GROUP BY day),
 days AS (SELECT day FROM hs UNION SELECT day FROM qs UNION SELECT day FROM ranking_snapshots UNION SELECT day FROM queue_score_sources)
 SELECT d.day, hs.n, qs.n, COALESCE(hs.unknown_gate,0),
 h.computed_at,h.model,h.preset,h.source_model,h.row_count,h.generation,h.queue_generation,
 q.computed_at,q.model,q.preset,q.source_model,q.row_count,q.generation,q.source_day,q.source_generation,q.source_computed_at
 FROM days d LEFT JOIN hs ON hs.day=d.day LEFT JOIN qs ON qs.day=d.day
 LEFT JOIN h ON h.day=d.day
 LEFT JOIN ranking_snapshots q ON q.kind='huntqueue' AND q.day=d.day ORDER BY d.day`
	rows, err := s.db.R.QueryContext(ctx, query)
	if err != nil {
		var version int
		if e := s.db.R.QueryRowContext(ctx, "SELECT MAX(version) FROM schema_migrations").Scan(&version); e == nil && version < 102 {
			return out, fmt.Errorf("ranking evaluation needs schema 102 or later (found %d). Upgrade a copy of the database before comparing: %w", version, err)
		}
		return out, fmt.Errorf("ranking evaluation: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var day string
		var hn, qn sql.NullInt64
		var unknownGate int
		var ha, hm, hp, hsource, qa, qm, qp, qsource sql.NullString
		var hr, qr, hg, qg, sourceGeneration, capturedFor sql.NullInt64
		var sourceDay, sourceAt sql.NullString
		if err := rows.Scan(&day, &hn, &qn, &unknownGate, &ha, &hm, &hp, &hsource, &hr, &hg, &capturedFor, &qa, &qm, &qp, &qsource, &qr, &qg, &sourceDay, &sourceGeneration, &sourceAt); err != nil {
			return out, err
		}
		date, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return out, fmt.Errorf("ranking evaluation: invalid snapshot day %q", day)
		}
		cut := RankingCut{Day: day, Start: date.AddDate(0, 0, 1)}
		cut.End = cut.Start.Add(horizon)
		hasH, hasQ := hn.Valid || ha.Valid, qn.Valid || qa.Valid
		if hasH {
			out.ScoreDays++
		}
		if hasQ {
			out.QueueDays++
		}
		if hasH && hasQ {
			out.PairedDays++
		}
		snapshot := func(kind string, at, model, preset, source sql.NullString, n sql.NullInt64) *RankingSnapshot {
			if !at.Valid {
				return nil
			}
			computed, _ := time.Parse(time.RFC3339Nano, at.String)
			m := &RankingSnapshot{Kind: kind, Day: day, ComputedAt: computed, Model: model.String, Preset: preset.String, SourceModel: source.String, Rows: int(n.Int64)}
			if m.ComputedAt.After(out.LastCapture) {
				out.LastCapture = m.ComputedAt
			}
			return m
		}
		cut.HuntScore = snapshot("huntscore", ha, hm, hp, hsource, hr)
		cut.HuntQueue = snapshot("huntqueue", qa, qm, qp, qsource, qr)
		if cut.HuntScore != nil {
			cut.HuntScore.Generation = hg.Int64
		}
		if cut.HuntQueue != nil {
			cut.HuntQueue.Generation = qg.Int64
			cut.HuntQueue.SourceDay = sourceDay.String
			cut.HuntQueue.SourceGeneration = sourceGeneration.Int64
			cut.HuntQueue.SourceComputedAt, _ = time.Parse(time.RFC3339Nano, sourceAt.String)
		}
		legacy := (hasH && (cut.HuntScore == nil || hm.String == "" || unknownGate > 0)) || (hasQ && (cut.HuntQueue == nil || qm.String == ""))
		validTime := func(m *RankingSnapshot) bool {
			return m != nil && !m.ComputedAt.IsZero() && !m.ComputedAt.Before(date) && m.ComputedAt.Before(cut.Start) && !m.ComputedAt.After(now)
		}
		switch {
		case legacy:
			cut.State = "legacy"
			out.LegacyDays++
		case !hasH || !hasQ:
			cut.State = "unpaired"
			out.UnpairedDays++
		case !validTime(cut.HuntScore) || !validTime(cut.HuntQueue) ||
			(capturedFor.Valid && capturedFor.Int64 != qg.Int64) ||
			cut.HuntScore.Generation <= 0 || cut.HuntQueue.SourceDay != day ||
			cut.HuntQueue.SourceGeneration != cut.HuntScore.Generation ||
			!cut.HuntQueue.SourceComputedAt.Equal(cut.HuntScore.ComputedAt) || hm.String != models.HuntScore || qm.String != models.HuntQueue || hsource.String != "" || qsource.String != hm.String || hp.String != qp.String || (models.Preset != "" && hp.String != models.Preset) || hr.Int64 != hn.Int64 || qr.Int64 != qn.Int64:
			cut.State = "incompatible"
			out.IncompatibleDays++
		case cut.End.After(now):
			cut.State = "immature"
			out.ImmatureDays++
			if out.NextMatureAt.IsZero() || cut.End.Before(out.NextMatureAt) {
				out.NextMatureAt = cut.End
			}
		default:
			cut.State = "ready"
			out.MatureCuts++
		}
		out.Cuts = append(out.Cuts, cut)
	}
	return out, rows.Err()
}
