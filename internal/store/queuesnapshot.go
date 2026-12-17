package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

// queueSnapshotHead bounds the program-level evaluation head. One best target
// per program prevents a large scope from hiding every other program's ranking.
const queueSnapshotHead = 300

// snapshotQueueHead atomically replaces the day's final program ranking and
// its provenance, including a genuinely empty queue. Earlier days are untouched.
func snapshotQueueHead(ctx context.Context, tx *Tx, rows []HuntQueueRow, now time.Time, source *QueueScoreSource) error {
	if now.IsZero() {
		return fmt.Errorf("queue snapshot: missing computation time")
	}
	head := make([]HuntQueueRow, 0, len(rows))
	for _, r := range rows {
		if r.Gate != "" {
			continue
		}
		if math.IsNaN(r.Score) || math.IsInf(r.Score, 0) {
			return fmt.Errorf("queue snapshot: non-finite score")
		}
		head = append(head, r)
	}
	sort.Slice(head, func(i, j int) bool {
		a, b := head[i], head[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.ProgramID != b.ProgramID {
			return a.ProgramID < b.ProgramID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	})
	seen := map[int64]bool{}
	chosen := make([]HuntQueueRow, 0, min(queueSnapshotHead, len(head)))
	for _, r := range head {
		if seen[r.ProgramID] {
			continue
		}
		seen[r.ProgramID] = true
		chosen = append(chosen, r)
		if len(chosen) == queueSnapshotHead {
			break
		}
	}
	day := now.UTC().Format(time.DateOnly)
	if _, err := tx.tx.ExecContext(ctx, `DELETE FROM queue_scores WHERE day = ?`, day); err != nil {
		return err
	}
	stmt, err := tx.tx.PrepareContext(ctx, `INSERT INTO queue_scores (day,program_id,kind,value,score) VALUES (?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, r := range chosen {
		if _, err := stmt.ExecContext(ctx, day, r.ProgramID, r.Kind, r.Value, r.Score); err != nil {
			return err
		}
	}
	meta := RankingSnapshot{Kind: "huntqueue", Day: day, ComputedAt: now.UTC(), Model: huntqueue.ModelVersion, Rows: len(chosen)}
	if source != nil {
		meta.SourceModel, meta.Preset = source.Model, source.Preset
		meta.SourceDay, meta.SourceGeneration, meta.SourceComputedAt = source.Day, source.Generation, source.ComputedAt
	}
	if err := saveRankingSnapshot(ctx, tx, meta); err != nil {
		return err
	}
	return captureQueueScores(ctx, tx, meta)
}

// QueueDays lists raw and versioned history, including recorded empty runs.
// Presence alone is not evidence of a compatible, mature evaluation cut.
func (s *Store) QueueDays(ctx context.Context) ([]string, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT day FROM queue_scores UNION SELECT day FROM ranking_snapshots WHERE kind='huntqueue' ORDER BY day`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// QueueScore is a saved target. Modern snapshots retain one best target per
// program; legacy rows may contain several and have no reliable provenance.
type QueueScore struct {
	ProgramID int64
	Kind      string
	Value     string
	Score     float64
}

// QueueOn is a day's queue head, best first.
func (s *Store) QueueOn(ctx context.Context, day string) ([]QueueScore, error) {
	rows, err := s.db.R.QueryContext(ctx,
		`SELECT program_id, kind, value, score FROM queue_scores WHERE day = ? ORDER BY score DESC, program_id, kind, value`,
		day)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []QueueScore
	for rows.Next() {
		var q QueueScore
		if err := rows.Scan(&q.ProgramID, &q.Kind, &q.Value, &q.Score); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// SnapshotGoal is the design's minimum count for planning a validation study.
// Daily, overlapping windows do not become independent evidence at this count;
// neither the page nor the CLI may treat reaching it as a passed validation.
const SnapshotGoal = 8
