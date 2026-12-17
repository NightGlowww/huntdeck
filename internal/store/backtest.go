package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// BountyByProgram reads native-unit amounts per program. These values must not
// be added across programs or labelled USD; evaluation uses EvaluationBounties.
func (s *Store) BountyByProgram(ctx context.Context, from, to time.Time) (map[int64]float64, error) {
	const q = `
SELECT program_id, SUM(bounty)
  FROM accepted_reports
 WHERE bounty IS NOT NULL AND bounty > 0
   AND accepted_at >= ? AND accepted_at < ?
 GROUP BY program_id`
	rows, err := s.db.R.QueryContext(ctx, q, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, fmt.Errorf("bounty by program: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]float64{}
	for rows.Next() {
		var id int64
		var sum float64
		if err := rows.Scan(&id, &sum); err != nil {
			return nil, err
		}
		out[id] = sum
	}
	return out, rows.Err()
}

// ScoreDays lists raw chart history, including legacy days without provenance.
// Use RankingEvaluationStatus before treating any day as an evaluation cut.
func (s *Store) ScoreDays(ctx context.Context) ([]string, error) {
	rows, err := s.db.R.QueryContext(ctx, "SELECT DISTINCT day FROM hunt_scores ORDER BY day")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var days []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		days = append(days, d)
	}
	return days, rows.Err()
}

// ProgramScoreAt is one program's HuntScore on a day.
type ProgramScoreAt struct {
	ProgramID int64
	Score     float64
	Fresh     float64
	Gate      string
	GateKnown bool
}

// ScoresOn reads the latest chart scores on one day, including later polls.
func (s *Store) ScoresOn(ctx context.Context, day string) ([]ProgramScoreAt, error) {
	return s.programScores(ctx, "SELECT program_id, score, fresh, gate FROM hunt_scores WHERE day = ? ORDER BY score DESC, program_id", day)
}

// EvaluationScores reads the source scores of a compatible daily queue cut.
func (s *Store) EvaluationScores(ctx context.Context, day string) ([]ProgramScoreAt, error) {
	return s.programScores(ctx, `WITH inputs AS (`+evaluationScoresForDay+`)
 SELECT program_id, score, fresh, gate FROM inputs ORDER BY score DESC, program_id`, day)
}

func (s *Store) programScores(ctx context.Context, query, day string) ([]ProgramScoreAt, error) {
	rows, err := s.db.R.QueryContext(ctx, query, day)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ProgramScoreAt
	for rows.Next() {
		var p ProgramScoreAt
		var gate sql.NullString
		if err := rows.Scan(&p.ProgramID, &p.Score, &p.Fresh, &gate); err != nil {
			return nil, err
		}
		p.Gate, p.GateKnown = gate.String, gate.Valid
		out = append(out, p)
	}
	return out, rows.Err()
}
