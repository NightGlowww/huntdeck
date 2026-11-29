package main

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/store"
)

type backtestFixture struct {
	d   *db.DB
	s   *store.Store
	ctx context.Context
	ids []int64
}

func newBacktestFixture(t *testing.T) *backtestFixture {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migs, dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	f := &backtestFixture{d: d, s: store.New(d, time.Now), ctx: ctx}
	for _, handle := range []string{"alpha", "beta"} {
		r, err := d.W.ExecContext(ctx, `INSERT INTO programs(platform,handle,name,url,state,offers_bounty,private,currency,first_seen_at,last_seen_at) VALUES ('fake',?,?,'https://example.com','open',1,0,'USD','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`, handle, handle)
		if err != nil {
			t.Fatal(err)
		}
		id, err := r.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		f.ids = append(f.ids, id)
	}
	return f
}

func (f *backtestFixture) snapshot(t *testing.T, day string, withQueue bool, queueIDs []int64) {
	t.Helper()
	at, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(20 * time.Hour)
	scores := []store.HuntScore{}
	for i, id := range f.ids {
		scores = append(scores, store.HuntScore{ProgramID: id, Detail: store.HuntDetail{At: at, Model: huntscore.ModelVersion, Preset: "balanced", Score: 90 - float64(i)*40}})
	}
	if err := f.s.SaveHuntScores(f.ctx, scores, nil); err != nil {
		t.Fatal(err)
	}
	if !withQueue {
		return
	}
	for i, id := range queueIDs {
		if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO queue_scores(day,program_id,kind,value,score) VALUES (?,?,'domain','example.com',?)`, day, id, 90-float64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO ranking_snapshots(kind,day,computed_at,model,preset,source_model,row_count,source_day,source_generation,source_computed_at) SELECT 'huntqueue',?,?,?,'balanced',?,?,day,generation,computed_at FROM ranking_snapshots WHERE kind='huntscore' AND day=?`, day, at.Add(time.Hour).Format(time.RFC3339), huntqueue.ModelVersion, huntscore.ModelVersion, len(queueIDs), day); err != nil {
		t.Fatal(err)
	}
}

func (f *backtestFixture) pay(t *testing.T, id int64, ref string, at time.Time, amount float64) {
	t.Helper()
	stamp := at.UTC().Format(time.RFC3339Nano)
	if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,?,?,?,?,?)`, id, ref, stamp, amount, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

func TestBacktestComparesOnlySharedMatureCuts(t *testing.T) {
	f := newBacktestFixture(t)
	for i, day := range []string{"2026-01-01", "2026-01-02", "2026-01-03"} {
		f.snapshot(t, day, i > 0, []int64{f.ids[0], f.ids[1]})
		at, _ := time.Parse(time.DateOnly, day)
		f.pay(t, f.ids[0], day, at.Add(36*time.Hour), 100)
	}
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), &out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	if !strings.Contains(body, "shared-cut totals over 2 cut(s), 2 with observed USD bounties: HuntScore $200.00, HuntQueue $200.00") || !strings.Contains(body, "unpaired=1") {
		t.Fatalf("different date sets compared: %s", body)
	}
	if strings.Contains(body, "captured more") || !strings.Contains(body, "Validation: not established") {
		t.Fatalf("descriptive samples promoted to proof: %s", body)
	}
}

func TestBacktestCapturesWhatWasPaidAfterBothObservations(t *testing.T) {
	f := newBacktestFixture(t)
	day := "2026-01-01"
	f.snapshot(t, day, true, f.ids)
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	f.pay(t, f.ids[0], "before", start.Add(-12*time.Hour), 9000) // already known when the late-day ranking was made
	f.pay(t, f.ids[0], "after-a", start.Add(12*time.Hour), 500)
	f.pay(t, f.ids[1], "after-b", start.Add(12*time.Hour), 100)
	f.pay(t, f.ids[0], "end", start.Add(24*time.Hour), 8000)
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, start.Add(24*time.Hour), &out); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	if !strings.Contains(body, "captures $500.00 of $600.00 observed (83.3%)") || !strings.Contains(body, "precision@1=1.000") {
		t.Fatalf("same-day or end-boundary bounty leaked into outcome: %s", body)
	}
	out.Reset()
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, start.Add(23*time.Hour), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "immature=1") || strings.Contains(out.String(), "captures $500.00") {
		t.Fatalf("unfinished window treated as complete: %s", out.String())
	}
}

func TestBacktestEmptyQueueIsObservedAndReadFailureIsNotAbsence(t *testing.T) {
	f := newBacktestFixture(t)
	f.snapshot(t, "2026-01-01", true, nil)
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	f.pay(t, f.ids[0], "paid", start.Add(time.Hour), 100)
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, start.Add(24*time.Hour), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "shared-cut totals over 1 cut(s)") || !strings.Contains(out.String(), "HuntQueue $0.00") {
		t.Fatalf("empty observed queue silently skipped: %s", out.String())
	}
	if _, err := f.d.W.ExecContext(f.ctx, `ALTER TABLE queue_scores RENAME TO queue_scores_missing`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, start.Add(24*time.Hour), &out); err == nil {
		t.Fatal("failed queue read was accepted as no snapshot")
	}
}

func TestBacktestLegacyHistoryDoesNotAcquireInventedProvenance(t *testing.T) {
	f := newBacktestFixture(t)
	if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO hunt_scores(program_id,day,score,fresh,competition,payout,response) VALUES (?,'2026-01-01',90,0,0,0,0)`, f.ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.W.ExecContext(f.ctx, `INSERT INTO queue_scores(day,program_id,kind,value,score) VALUES ('2026-01-01',?,'domain','example.com',90)`, f.ids[0]); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBacktest(f.ctx, f.s, 1, 24*time.Hour, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "legacy=1") || !strings.Contains(out.String(), "matched mature cuts: 0") {
		t.Fatalf("legacy passed: %s", out.String())
	}
}

func TestBacktestRejectsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{{"-top", "0"}, {"-top", "-1"}, {"-top", "101"}, {"-horizon", "0h"}, {"-horizon", "-1h"}, {"-horizon", "12h"}, {"unexpected"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := backtestCmd(args, &out, &errOut); code != 2 {
				t.Fatalf("code=%d, err=%s", code, errOut.String())
			}
		})
	}
}

func TestBacktestMetricsDeterministicAndBounded(t *testing.T) {
	scores := []store.ProgramScoreAt{{ProgramID: 2, Score: 50, GateKnown: true}, {ProgramID: 1, Score: 50, GateKnown: true}}
	queue := []store.QueueScore{{ProgramID: 2, Score: 50}, {ProgramID: 1, Score: 50}, {ProgramID: 1, Score: 49}}
	hs, q, err := evaluationOrder(scores, queue)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 2 || hs[0] != 1 || len(q) != 2 || q[0] != 1 {
		t.Fatalf("unstable ties: %v / %v", hs, q)
	}
	paid := store.EvaluationOutcome{USDByProgram: map[int64]float64{1: 100, 2: 50}, PaidPrograms: map[int64]bool{1: true, 2: true}}
	best := rankingMetrics(hs, paid, 1)
	worse := rankingMetrics([]int64{2, 1}, paid, 1)
	if best.CaptureUSD != 100 || best.Precision != 1 || math.Abs(best.NDCG-1) > 1e-9 || worse.NDCG >= best.NDCG || worse.NDCG < 0 {
		t.Fatalf("metrics: %+v %+v", best, worse)
	}
	empty := rankingMetrics(nil, paid, 1)
	if empty.Selected != 0 || empty.Precision != 0 || empty.NDCG != 0 {
		t.Fatalf("empty ranking: %+v", empty)
	}
}
