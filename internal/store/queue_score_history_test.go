package store

import (
	"errors"
	"testing"
	"time"
)

// The queue runs every 30 minutes. A later poll often replaces the last
// chart score of the UTC day before there is another queue build.
func TestQueueHistorySurvivesLaterScoreRefresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
	}{
		{"end of day", 11 * time.Minute},
		{"same timestamp", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newQueueTest(t)
			at := time.Date(2026, 12, 9, 23, 45, 0, 123456789, time.UTC)
			day := at.Format(time.DateOnly)
			id := q.ids["acme"]
			if _, err := q.s.db.W.ExecContext(q.ctx, "UPDATE programs SET currency='USD'"); err != nil {
				t.Fatal(err)
			}
			score := HuntScore{ProgramID: id, Detail: HuntDetail{At: at, Model: evaluationScoreModel, Preset: "balanced", Score: 70}}
			if err := q.s.SaveHuntScores(q.ctx, []HuntScore{score}, nil); err != nil {
				t.Fatal(err)
			}
			if err := q.s.RefreshHuntQueue(q.ctx, at); err != nil {
				t.Fatal(err)
			}
			if _, err := q.s.db.W.ExecContext(q.ctx, "UPDATE programs SET currency='XYZ'"); err != nil {
				t.Fatal(err)
			}
			score.Detail.At = at.Add(tc.delay)
			score.Detail.Score, score.Detail.Gate = 15, "ignored"
			if err := q.s.SaveHuntScores(q.ctx, []HuntScore{score}, nil); err != nil {
				t.Fatal(err)
			}
			live, err := q.s.ScoresOn(q.ctx, day)
			if err != nil || len(live) != 1 || live[0].Score != 15 {
				t.Fatalf("chart lost its latest run: %+v, %v", live, err)
			}

			saved, err := q.s.EvaluationScores(q.ctx, day)
			if err != nil || len(saved) != 1 || saved[0].Score != 70 || !saved[0].GateKnown || saved[0].Gate != "" {
				t.Fatalf("the queue's source score was overwritten: %+v, %v", saved, err)
			}
			start := at.Truncate(24 * time.Hour).Add(24 * time.Hour)
			end := start.Add(DefaultEvaluationHorizon)
			status, err := q.s.RankingEvaluationStatus(q.ctx, start, DefaultEvaluationHorizon, evaluationModels())
			if err != nil || status.ImmatureDays != 1 || !status.NextMatureAt.Equal(end) || status.MatureCuts != 0 {
				t.Fatalf("last pair lost at midnight: %+v, %v", status, err)
			}
			status, err = q.s.RankingEvaluationStatus(q.ctx, end, DefaultEvaluationHorizon, evaluationModels())
			if err != nil || status.MatureCuts != 1 || status.Cuts[0].HuntScore.Generation != 1 {
				t.Fatalf("completed pair lost: %+v, %v", status, err)
			}
			if _, err = q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,'fixture',?,50,?,?)`, id, ts(start), ts(start), ts(start)); err != nil {
				t.Fatal(err)
			}
			got, err := q.s.EvaluationBounties(q.ctx, day, start, end)
			if err != nil || got.USDByProgram[id] != 50 {
				t.Fatalf("later currency or gate leaked into history: %+v, %v", got, err)
			}
		})
	}
}

func TestQueueHistoryReplacementAndRollback(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	evaluationSnapshot(t, q, at, []HuntQueueRow{{ProgramID: q.ids["acme"], Kind: "domain", Value: "a.example.com", Score: 70}})
	if err := q.s.SaveHuntScoresAt(q.ctx, nil, nil, at.Add(2*time.Hour), evaluationScoreModel, "balanced"); err != nil {
		t.Fatal(err)
	}
	check := func(wantScores, wantQueue int) {
		t.Helper()
		got, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(4*24*time.Hour), 24*time.Hour, evaluationModels())
		if err != nil || got.MatureCuts != 1 || got.Cuts[0].HuntScore.Rows != wantScores || got.Cuts[0].HuntQueue.Rows != wantQueue {
			t.Fatalf("want paired rows %d/%d, got %+v, %v", wantScores, wantQueue, got, err)
		}
	}
	check(2, 1)
	abort := errors.New("abort after saving pair")
	err := q.s.Write(q.ctx, func(tx *Tx) error {
		source, err := readQueueScoreSource(q.ctx, tx.tx)
		if err != nil {
			return err
		}
		if err = snapshotQueueHead(q.ctx, tx, nil, at.Add(3*time.Hour), source); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	check(2, 1)
	if err = q.s.RefreshHuntQueue(q.ctx, at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	// A subsequent non-empty chart run must not fill a recorded empty set.
	score := HuntScore{ProgramID: q.ids["acme"], Detail: HuntDetail{At: at.Add(4 * time.Hour), Model: evaluationScoreModel, Preset: "balanced", Score: 50}}
	if err = q.s.SaveHuntScores(q.ctx, []HuntScore{score}, nil); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	if saved, err := q.s.EvaluationScores(q.ctx, at.Format(time.DateOnly)); err != nil || len(saved) != 0 {
		t.Fatalf("live rows replaced an empty snapshot: %+v, %v", saved, err)
	}
}

func TestQueueHistoryRejectsMismatchedOrIncompleteCopies(t *testing.T) {
	for _, tc := range []struct {
		name, damage string
	}{
		{"lost input row", "DELETE FROM queue_score_inputs"},
		{"different queue build", "UPDATE ranking_snapshots SET generation=generation+1 WHERE kind='huntqueue'"},
		{"different source", "UPDATE ranking_snapshots SET source_generation=source_generation+1 WHERE kind='huntqueue'"},
		{"uncaptured overwritten run", "DELETE FROM queue_score_sources; UPDATE ranking_snapshots SET generation=generation+1 WHERE kind='huntscore'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newQueueTest(t)
			at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
			evaluationSnapshot(t, q, at, nil)
			if _, err := q.s.db.W.ExecContext(q.ctx, tc.damage); err != nil {
				t.Fatal(err)
			}
			got, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(72*time.Hour), 24*time.Hour, evaluationModels())
			if err != nil || got.MatureCuts != 0 || got.IncompatibleDays != 1 {
				t.Fatalf("invalid history was accepted: %+v, %v", got, err)
			}
		})
	}
}

func TestQueueHistoryRejectsLatePreviousDayWrites(t *testing.T) {
	q := newQueueTest(t)
	midnight := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	before := midnight.Add(-time.Minute)
	evaluationSnapshot(t, q, before.Add(-time.Hour), nil)
	if err := q.s.SaveHuntScoresAt(q.ctx, nil, nil, midnight, evaluationScoreModel, "balanced"); err != nil {
		t.Fatal(err)
	}
	// Simulate work started on the prior day reaching the writer after
	// today's first commit. Neither live inputs nor yesterday's pair may change.
	if err := q.s.SaveHuntScoresAt(q.ctx, nil, nil, before, evaluationScoreModel, "balanced"); err == nil {
		t.Error("a stale run could overwrite today's inputs")
	}
	if err := q.s.refreshHuntQueue(q.ctx, before); !errors.Is(err, ErrQueueSourceChanged) {
		t.Errorf("queue did not request a retry with a fresh clock: %v", err)
	}
	got, err := q.s.RankingEvaluationStatus(q.ctx, midnight.Add(time.Hour), DefaultEvaluationHorizon, evaluationModels())
	if err != nil || got.ImmatureDays != 1 || got.UnpairedDays != 1 || got.Cuts[0].HuntScore.Rows != 2 {
		t.Fatalf("late write lost yesterday's pair: %+v, %v", got, err)
	}
}
