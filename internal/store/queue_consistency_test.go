package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

func consistencyQueue(t *testing.T) (*queueTest, time.Time) {
	t.Helper()
	q := newQueueTest(t)
	at := q.s.Now()
	q.s.now = func() time.Time { return at }
	q.seed(t, []queueSeed{{"acme", "domain", "fixture.example.com", 80, "", at}})
	queueV2Programs(t, q)
	var scores []HuntScore
	for _, id := range q.ids {
		scores = append(scores, HuntScore{ProgramID: id, Detail: consistencyDetail(80, "balanced", at)})
	}
	targets := []TargetScore{{ProgramID: q.ids["acme"], Kind: "domain", Value: "fixture.example.com", Bounty: true, AddedAt: at, Score: 80}}
	if err := q.s.SaveHuntScoresAt(q.ctx, scores, targets, at, evaluationScoreModel, "balanced"); err != nil {
		t.Fatal(err)
	}
	return q, at
}

func consistencyDetail(value float64, preset string, at time.Time) HuntDetail {
	return HuntDetail{Model: evaluationScoreModel, Preset: preset, At: at, Score: value * .65, Parts: []HuntPart{
		{Key: "fresh", Score: 0, Weight: .35, Known: true}, {Key: "competition", Score: value, Weight: .30, Known: true},
		{Key: "payout", Score: value, Weight: .25, Known: true}, {Key: "response", Score: value, Weight: .10, Known: true},
	}}
}

// Hold the real writer connection until the candidate read transaction has
// finished and RefreshHuntQueue is waiting to save. No production hook or fake
// SQL condition is involved in this interleaving.
func waitQueueWriter(t *testing.T, q *queueTest, before int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for q.s.db.W.Stats().WaitCount == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if q.s.db.W.Stats().WaitCount == before {
		t.Fatal("queue rebuild never reached the writer after reading candidates")
	}
}

func changeScoringWhileLocked(t *testing.T, q *queueTest, tx *sql.Tx, at time.Time, preset string, value float64) {
	t.Helper()
	raw, err := json.Marshal(consistencyDetail(value, preset, at))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(q.ctx, `UPDATE programs SET hunt_score=?,hunt_detail=?`, value*.65, string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(q.ctx, `UPDATE hunt_scores SET score=?,competition=?,payout=?,response=? WHERE day=?`, value*.65, value, value, value, at.UTC().Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
	// This is the same generation update used by SaveHuntScoresAt, within the
	// same writer transaction as its score changes.
	if err = saveRankingSnapshot(q.ctx, &Tx{tx: tx, now: ts(at)}, RankingSnapshot{Kind: "huntscore", Day: at.UTC().Format(time.DateOnly), ComputedAt: at, Model: evaluationScoreModel, Preset: preset, Rows: len(q.ids)}); err != nil {
		t.Fatal(err)
	}
}

func TestQueueRebuildRetriesChangedScoreSource(t *testing.T) {
	for _, preset := range []string{"payout", "balanced"} {
		t.Run(preset, func(t *testing.T) {
			q, at := consistencyQueue(t)
			ctx, cancel := context.WithTimeout(q.ctx, 10*time.Second)
			defer cancel()
			source, err := readQueueScoreSource(ctx, q.s.db.R)
			if err != nil {
				t.Fatal(err)
			}
			lock, err := q.s.db.W.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback() }()
			waited := q.s.db.W.Stats().WaitCount
			done := make(chan error, 1)
			go func() { done <- q.s.RefreshHuntQueue(ctx, at) }()
			waitQueueWriter(t, q, waited)
			// Equal model, timestamp and (in the second case) preset still changes the
			// observed generation. Comparing labels alone would miss this change.
			changeScoringWhileLocked(t, q, lock, at, preset, 10)
			if err = lock.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			view, err := q.s.HuntQueueSnapshot(ctx, QueueFilter{}, 10, 0, 10)
			if err != nil || len(view.Rows) != 1 {
				t.Fatalf("view rows=%d error=%v", len(view.Rows), err)
			}
			quality := -1.0
			for _, factor := range view.Rows[0].Factors {
				if factor.Name == "quality" {
					quality = factor.Value
				}
			}
			// Competition=10 < 35 triggers v6 crowding dampener: 0.10 * (0.60 + 0.40*(10/35)).
			wantQuality := .1 * (0.60 + 0.40*(10.0/35.0))
			if math.Abs(quality-wantQuality) > 1e-9 || view.Coverage.Source == nil || view.Coverage.Source.Generation != source.Generation+1 || view.Coverage.Source.Preset != preset {
				t.Fatalf("old-input factors stamped with new provenance: quality=%v want=%v source=%+v", quality, wantQuality, view.Coverage.Source)
			}
			eval, err := q.s.RankingEvaluationStatus(ctx, at.UTC().Truncate(24*time.Hour).Add(48*time.Hour), 24*time.Hour, RankingModels{HuntScore: evaluationScoreModel, HuntQueue: huntqueue.ModelVersion, Preset: preset})
			if err != nil || eval.MatureCuts != 1 {
				t.Fatalf("retried matching run not comparable: %+v %v", eval, err)
			}
			t.Logf("writer changed generation %d -> %d; rebuilt quality %.2f with preset %s", source.Generation, view.Coverage.Source.Generation, quality, preset)
		})
	}
}

func TestQueueRebuildBoundsRetriesAndPreservesPreviousBuild(t *testing.T) {
	q, at := consistencyQueue(t)
	if err := q.s.RefreshHuntQueue(q.ctx, at); err != nil {
		t.Fatal(err)
	}
	previous, err := q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 10, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	retryReached := []chan struct{}{make(chan struct{}), make(chan struct{})}
	resume := []chan struct{}{make(chan struct{}), make(chan struct{})}
	var clockCalls atomic.Int32
	ctx, cancel := context.WithTimeout(q.ctx, 10*time.Second)
	defer cancel()
	q.s.now = func() time.Time {
		n := clockCalls.Add(1)
		if n == 2 || n == 4 {
			i := int(n/2) - 1
			close(retryReached[i])
			select {
			case <-resume[i]:
			case <-ctx.Done():
			}
		}
		return at
	}
	lock, err := q.s.db.W.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	waited := q.s.db.W.Stats().WaitCount
	done := make(chan error, 1)
	go func() { done <- q.s.RefreshHuntQueue(ctx, at) }()
	for i := 0; i < 3; i++ {
		waitQueueWriter(t, q, waited)
		changeScoringWhileLocked(t, q, lock, at, "balanced", float64(60-i*10))
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			select {
			case <-retryReached[i]:
			case <-ctx.Done():
				t.Fatal("retry did not release its writer transaction")
			}
			lock, err = q.s.db.W.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			waited = q.s.db.W.Stats().WaitCount
			close(resume[i])
		}
	}
	if err = <-done; !errors.Is(err, ErrQueueSourceChanged) {
		t.Fatalf("continuous churn should reject after bounded retries: %v", err)
	}
	current, err := q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 10, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(previous.Rows, current.Rows) || !reflect.DeepEqual(previous.Coverage, current.Coverage) {
		t.Fatal("failed build overwrote the previous complete ranking or coverage")
	}
	if q.s.db.W.Stats().InUse != 0 {
		t.Fatal("failed retry leaked its writer")
	}
}

type interleavedQueueReader struct {
	*sql.Tx
	beforeSecond func() error
	calls        int
}

func (r *interleavedQueueReader) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	r.calls++
	if r.calls == 2 {
		if err := r.beforeSecond(); err != nil {
			return nil, err
		}
	}
	return r.Tx.QueryContext(ctx, query, args...)
}

func TestQueueSnapshotKeepsActualRebuildOutsideItsReadView(t *testing.T) {
	q, at := consistencyQueue(t)
	if err := q.s.RefreshHuntQueue(q.ctx, at); err != nil {
		t.Fatal(err)
	}
	readerPool := q.s.db.R
	tx, err := readerPool.BeginTx(q.ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	rebuilt := false
	reader := &interleavedQueueReader{Tx: tx, beforeSecond: func() error {
		if err := q.s.SetIgnored(q.ctx, q.ids["acme"], true); err != nil {
			return err
		}
		if err := q.s.RefreshHuntQueue(q.ctx, at.Add(time.Second)); err != nil {
			return err
		}
		rebuilt = true
		// This independent request must see the new database. A shared-reader
		// pointer swap or process-wide lock would leak the old view or deadlock.
		count, _, err := q.s.HuntQueueCount(q.ctx, QueueFilter{})
		if err == nil && count != 0 {
			return errors.New("unrelated reader inherited the request snapshot")
		}
		return err
	}}
	view, err := readQueueSnapshot(q.ctx, reader, QueueFilter{}, 100, 0, 20, at)
	if err != nil {
		t.Fatal(err)
	}
	if !rebuilt || view.Facets.Total != 1 || len(view.Rows) != 1 || view.Coverage.Retained != 1 || !view.ComputedAt.Equal(at.Truncate(time.Millisecond)) {
		t.Fatalf("mixed queue builds: rebuilt=%v total=%d rows=%d retained=%d at=%v", rebuilt, view.Facets.Total, len(view.Rows), view.Coverage.Retained, view.ComputedAt)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	next, err := q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 100, 0, 20)
	if err != nil || next.Facets.Total != 0 || len(next.Rows) != 0 || next.Coverage.Retained != 0 {
		t.Fatalf("new request did not see the committed empty build: %+v %v", next, err)
	}
	if q.s.db.R != readerPool {
		t.Fatal("shared reader pool was replaced")
	}
}

func TestQueueSnapshotErrorsReleaseReaderAndKeepUnknownEvidence(t *testing.T) {
	q, at := consistencyQueue(t)
	if err := q.s.RefreshHuntQueue(q.ctx, at); err != nil {
		t.Fatal(err)
	}
	if err := q.s.Write(q.ctx, func(tx *Tx) error { return tx.PutSetting(q.ctx, queueCoverageSetting, "not json") }); err != nil {
		t.Fatal(err)
	}
	view, err := q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 100, 0, 20)
	if err != nil || view.CoverageError == nil || len(view.Rows) != 1 {
		t.Fatalf("failed optional coverage became zero or destroyed rows: %+v %v", view, err)
	}
	if _, err = q.s.db.W.ExecContext(q.ctx, "ALTER TABLE hunt_queue RENAME TO hunt_queue_unavailable"); err != nil {
		t.Fatal(err)
	}
	if _, err = q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 100, 0, 20); err == nil {
		t.Fatal("mandatory read failure became an empty result")
	}
	if q.s.db.R.Stats().InUse != 0 {
		t.Fatal("failed snapshot leaked its reader transaction")
	}
	if _, err = q.s.db.W.ExecContext(q.ctx, "ALTER TABLE hunt_queue_unavailable RENAME TO hunt_queue"); err != nil {
		t.Fatal(err)
	}
	if err = q.s.RefreshHuntQueue(q.ctx, at); err != nil {
		t.Fatal(err)
	}
	view, err = q.s.HuntQueueSnapshot(q.ctx, QueueFilter{}, 100, 0, 20)
	if err != nil || view.CoverageError != nil || !view.Coverage.Known || len(view.Rows) != 1 {
		t.Fatalf("read did not recover: %+v %v", view, err)
	}
	canceled, cancel := context.WithCancel(q.ctx)
	cancel()
	if _, err = q.s.HuntQueueSnapshot(canceled, QueueFilter{}, 100, 0, 20); err == nil {
		t.Fatal("canceled read unexpectedly succeeded")
	}
	if q.s.db.R.Stats().InUse != 0 {
		t.Fatal("canceled snapshot leaked its reader")
	}
}

func TestQueueGenerationTracksEmptyAndSameTimestampRuns(t *testing.T) {
	q, at := consistencyQueue(t)
	first, err := readQueueScoreSource(q.ctx, q.s.db.R)
	if err != nil {
		t.Fatal(err)
	}
	if err = q.s.SaveHuntScoresAt(q.ctx, nil, nil, at, evaluationScoreModel, "balanced"); err != nil {
		t.Fatal(err)
	}
	second, err := readQueueScoreSource(q.ctx, q.s.db.R)
	if err != nil {
		t.Fatal(err)
	}
	if first.same(second) || second.Generation != first.Generation+1 || !first.ComputedAt.Equal(second.ComputedAt) {
		t.Fatalf("equal labels hid a new empty scoring run: %+v %+v", first, second)
	}
}
