package store

import (
	"context"
	"fmt"
)

// captureQueueScores runs in the same writer transaction as the queue head.
// Replacing its source cascades to the previous input rows for this day only.
// Keep the original row count so an incomplete copy cannot become a valid cut.
func captureQueueScores(ctx context.Context, tx *Tx, queue RankingSnapshot) error {
	if _, err := tx.tx.ExecContext(ctx, `DELETE FROM queue_score_sources WHERE day=?`, queue.Day); err != nil {
		return fmt.Errorf("replace queue score source: %w", err)
	}
	if queue.SourceDay != queue.Day {
		// An absent or previous-day source is not a matching daily snapshot.
		return nil
	}
	result, err := tx.tx.ExecContext(ctx, `INSERT INTO queue_score_sources
 (day,queue_generation,generation,computed_at,model,preset,row_count)
 SELECT h.day,q.generation,h.generation,h.computed_at,h.model,h.preset,h.row_count
 FROM ranking_snapshots h JOIN ranking_snapshots q ON q.day=h.day AND q.kind='huntqueue'
 WHERE h.kind='huntscore' AND h.day=? AND h.source_model=''
 AND q.source_day=h.day AND q.source_generation=h.generation AND q.source_computed_at=h.computed_at
 AND q.source_model=h.model AND q.preset=h.preset`, queue.Day)
	if err != nil {
		return fmt.Errorf("save queue score source: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check queue score source: %w", err)
	}
	if n != 1 {
		return ErrQueueSourceChanged
	}
	_, err = tx.tx.ExecContext(ctx, `INSERT INTO queue_score_inputs (day,program_id,score,fresh,gate,currency)
 SELECT day,program_id,score,fresh,gate,currency FROM hunt_scores WHERE day=?`, queue.Day)
	if err != nil {
		return fmt.Errorf("save queue score inputs: %w", err)
	}
	return nil
}

// Use the same program set for scores, eligibility, coverage and currency.
// Only pre-capture dates may use the chart rows after the strict provenance
// check in RankingEvaluationStatus. Zero saved rows never trigger a fallback.
const evaluationScoresForDay = `SELECT program_id,score,fresh,gate,currency FROM queue_score_inputs WHERE day=?1
 UNION ALL
 SELECT program_id,score,fresh,gate,currency FROM hunt_scores WHERE day=?1
 AND NOT EXISTS (SELECT 1 FROM queue_score_sources WHERE day=?1)`
