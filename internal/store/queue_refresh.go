package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const MinQueueScore = 10
const queueRetainedLimit = 2000

// RefreshHuntQueue evaluates all eligible candidates, then retains a bounded,
// program-diverse head. Coverage and the rows commit together, including an
// empty queue; readers never mistake a successfully empty build for not ready.
// ErrQueueSourceChanged preserves the previous complete build when concurrent
// scoring does not settle within the bounded retries.
var ErrQueueSourceChanged = errors.New("HuntScore changed while building the queue")

func (s *Store) RefreshHuntQueue(ctx context.Context, now time.Time) error {
	const attempts = 3
	for attempt := 0; attempt < attempts; attempt++ {
		err := s.refreshHuntQueue(ctx, now)
		if !errors.Is(err, ErrQueueSourceChanged) {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now = s.Now()
	}
	return fmt.Errorf("%w after %d attempts; retry the rebuild", ErrQueueSourceChanged, attempts)
}

func (s *Store) refreshHuntQueue(ctx context.Context, now time.Time) error {
	selected, coverage, err := s.selectQueueCandidates(ctx, now, QueueFilter{}, queueRetainedLimit, MinQueueScore)
	if err != nil {
		return err
	}
	rows := make([]HuntQueueRow, 0, len(selected))
	for _, row := range selected {
		in, res := row.Input, row.Result
		rows = append(rows, HuntQueueRow{ProgramID: in.ProgramID, Platform: in.Platform, Handle: in.Handle, Name: in.Name,
			Kind: in.Kind, Value: in.Value, Apex: in.Apex, Score: res.Score, Gate: string(res.Gate), Ready: in.Ready, ArtexReady: in.ArtexReady, Reasons: res.Reasons,
			Factors: res.Factors, ComputedAt: now.UTC()})
	}
	metadata, err := json.Marshal(coverage)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *Tx) error {
		currentSource, err := readQueueScoreSource(ctx, tx.tx)
		if err != nil {
			return err
		}
		// A rebuild can start just before midnight and first read the
		// following day's scores. Retry with a fresh clock in that case.
		if !coverage.Source.same(currentSource) || (currentSource != nil && currentSource.Day > now.UTC().Format(time.DateOnly)) {
			return ErrQueueSourceChanged
		}
		if _, err := tx.tx.ExecContext(ctx, "DELETE FROM hunt_queue"); err != nil {
			return err
		}
		stmt, err := tx.tx.PrepareContext(ctx, `INSERT INTO hunt_queue(program_id,kind,value,apex,score,gate,reasons,factors,computed_at,ready,artex_ready) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		if err := snapshotQueueHead(ctx, tx, rows, now, coverage.Source); err != nil {
			return err
		}
		for _, r := range rows {
			reasons, err := json.Marshal(r.Reasons)
			if err != nil {
				return err
			}
			factors, err := json.Marshal(r.Factors)
			if err != nil {
				return err
			}
			if _, err := stmt.ExecContext(ctx, r.ProgramID, r.Kind, r.Value, r.Apex, r.Score, r.Gate, string(reasons), string(factors), ts(now), r.Ready, r.ArtexReady); err != nil {
				return err
			}
		}
		if _, err := tx.tx.ExecContext(ctx, `INSERT INTO queue_dropped(day,below_floor,computed_at) VALUES(?,?,?)
   ON CONFLICT(day) DO UPDATE SET below_floor=excluded.below_floor,computed_at=excluded.computed_at`, now.UTC().Format(time.DateOnly), coverage.BelowFloor, ts(now)); err != nil {
			return err
		}
		return tx.PutSetting(ctx, queueCoverageSetting, string(metadata))
	})
}
