package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// SaveHuntScores stores the current program scores, the day's history row
// for each, and the target scores in place of the previous ones, in one
// transaction. Programs not scored (removed ones) lose theirs.
func (s *Store) SaveHuntScores(ctx context.Context, scores []HuntScore, targets []TargetScore) error {
	return s.saveHuntScores(ctx, scores, targets, RankingSnapshot{})
}

// SaveHuntScoresAt supplies provenance even when there are no programs to score.
// Refresh callers should use this entry point so an empty run is distinguishable
// from history whose computation time or model was never recorded.
func (s *Store) SaveHuntScoresAt(ctx context.Context, scores []HuntScore, targets []TargetScore, at time.Time, model, preset string) error {
	if at.IsZero() || model == "" {
		return fmt.Errorf("hunt scores: snapshot time and model are required")
	}
	return s.saveHuntScores(ctx, scores, targets, RankingSnapshot{Kind: "huntscore", Day: at.UTC().Format(time.DateOnly), ComputedAt: at.UTC(), Model: model, Preset: preset})
}

func (s *Store) saveHuntScores(ctx context.Context, scores []HuntScore, targets []TargetScore, empty RankingSnapshot) error {
	// A daily row is the latest complete scoring run, not the union of every
	// program that appeared earlier in the day. Grouping also keeps fixture or
	// import callers that explicitly save several days deterministic.
	type run struct {
		meta  RankingSnapshot
		ids   map[int64]bool
		mixed bool
	}
	runs := map[string]*run{}
	for _, sc := range scores {
		if sc.Detail.At.IsZero() {
			return fmt.Errorf("hunt scores: missing computation time")
		}
		day := sc.Detail.At.UTC().Format(time.DateOnly)
		r := runs[day]
		if r == nil {
			r = &run{meta: RankingSnapshot{Kind: "huntscore", Day: day, ComputedAt: sc.Detail.At.UTC(), Model: sc.Detail.Model, Preset: sc.Detail.Preset}, ids: map[int64]bool{}}
			runs[day] = r
		}
		if r.meta.Model != sc.Detail.Model || r.meta.Preset != sc.Detail.Preset {
			r.mixed = true
		}
		if sc.Detail.At.After(r.meta.ComputedAt) {
			r.meta.ComputedAt = sc.Detail.At.UTC()
		}
		r.ids[sc.ProgramID] = true
	}
	if len(runs) == 0 {
		if empty.ComputedAt.IsZero() {
			now := s.Now().UTC()
			empty = RankingSnapshot{Kind: "huntscore", Day: now.Format(time.DateOnly), ComputedAt: now}
		}
		runs[empty.Day] = &run{meta: empty, ids: map[int64]bool{}}
	}
	return s.Write(ctx, func(tx *Tx) error {
		// Live refreshes replace the current inputs. A poll that started
		// before midnight must not install yesterday's inputs under today's
		// already committed source. Check after acquiring the writer.
		if empty.Day != "" {
			var superseded bool
			if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM ranking_snapshots WHERE kind='huntscore' AND day>?)`, empty.Day).Scan(&superseded); err != nil {
				return fmt.Errorf("check score day: %w", err)
			}
			if superseded {
				return fmt.Errorf("hunt scores: a newer UTC day has already been saved")
			}
		}
		for day := range runs {
			if _, err := tx.tx.ExecContext(ctx, `DELETE FROM hunt_scores WHERE day = ?`, day); err != nil {
				return err
			}
		}
		if _, err := tx.tx.ExecContext(ctx, `DELETE FROM target_scores`); err != nil {
			return err
		}
		for _, t := range targets {
			b, err := json.Marshal(t.Reasons)
			if err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(ctx, `
				INSERT INTO target_scores (program_id, kind, value, apex, bounty, added_at, joined, score, reasons) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (program_id, kind, value) DO UPDATE SET apex = excluded.apex, bounty = excluded.bounty,
					added_at = excluded.added_at, joined = excluded.joined, score = excluded.score, reasons = excluded.reasons
				WHERE excluded.score > target_scores.score`,
				t.ProgramID, t.Kind, t.Value, t.Apex, b2i(t.Bounty), ts(t.AddedAt), b2i(t.Joined), t.Score, string(b)); err != nil {
				return err
			}
		}
		if _, err := tx.tx.ExecContext(ctx, `UPDATE programs SET hunt_score = NULL, hunt_detail = NULL WHERE removed_at IS NOT NULL AND hunt_score IS NOT NULL`); err != nil {
			return err
		}
		for _, sc := range scores {
			b, err := json.Marshal(sc.Detail)
			if err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(ctx, `UPDATE programs SET hunt_score = ?, hunt_detail = ? WHERE id = ?`,
				sc.Detail.Score, string(b), sc.ProgramID); err != nil {
				return err
			}
			part := map[string]float64{}
			freshWeighted := 0.0
			for _, p := range sc.Detail.Parts {
				part[p.Key] = p.Score
				if p.Key == "fresh" {
					// What freshness actually contributed to the total: the queue
					// subtracts this, not the raw part.
					freshWeighted = p.Score * p.Weight
				}
			}
			if _, err := tx.tx.ExecContext(ctx, `
				INSERT INTO hunt_scores (program_id, day, score, fresh, competition, payout, response, fresh_weighted, gate, currency)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT UPPER(TRIM(COALESCE(currency, ''))) FROM programs WHERE id = ?))
				ON CONFLICT (program_id, day) DO UPDATE SET score = excluded.score, fresh = excluded.fresh,
					competition = excluded.competition, payout = excluded.payout, response = excluded.response,
					fresh_weighted = excluded.fresh_weighted, gate = excluded.gate, currency = excluded.currency`,
				sc.ProgramID, sc.Detail.At.UTC().Format(time.DateOnly), sc.Detail.Score, part["fresh"], part["competition"],
				part["payout"], part["response"], freshWeighted, sc.Detail.Gate, sc.ProgramID); err != nil {
				return err
			}
		}
		for _, r := range runs {
			r.meta.Rows = len(r.ids)
			if r.mixed {
				r.meta.Model = ""
			} // mixed runs remain history, not model evidence
			if err := saveRankingSnapshot(ctx, tx, r.meta); err != nil {
				return err
			}
		}
		return nil
	})
}
