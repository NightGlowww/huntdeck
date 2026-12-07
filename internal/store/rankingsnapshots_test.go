package store

import (
	"math"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

const evaluationScoreModel = "huntscore-v3"

func evaluationSnapshot(t *testing.T, q *queueTest, at time.Time, rows []HuntQueueRow) {
	t.Helper()
	scores := []HuntScore{}
	for _, handle := range []string{"acme", "globex"} {
		scores = append(scores, HuntScore{ProgramID: q.ids[handle], Detail: HuntDetail{Score: 70, Model: evaluationScoreModel, Preset: "balanced", At: at}})
	}
	if err := q.s.SaveHuntScores(q.ctx, scores, nil); err != nil {
		t.Fatal(err)
	}
	if err := q.s.Write(q.ctx, func(tx *Tx) error {
		source, err := readQueueScoreSource(q.ctx, tx.tx)
		if err != nil {
			return err
		}
		return snapshotQueueHead(q.ctx, tx, rows, at.Add(time.Hour), source)
	}); err != nil {
		t.Fatal(err)
	}
}

func evaluationModels() RankingModels {
	return RankingModels{HuntScore: evaluationScoreModel, HuntQueue: huntqueue.ModelVersion, Preset: "balanced"}
}

func TestRankingEvaluationMaturityAndProvenance(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	evaluationSnapshot(t, q, at, []HuntQueueRow{{ProgramID: q.ids["acme"], Kind: "domain", Value: "a.example.com", Score: 70}})
	end := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	before, err := q.s.RankingEvaluationStatus(q.ctx, end.Add(-time.Nanosecond), 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if before.MatureCuts != 0 || before.ImmatureDays != 1 || !before.NextMatureAt.Equal(end) {
		t.Fatalf("incomplete window: %+v", before)
	}
	got, err := q.s.RankingEvaluationStatus(q.ctx, end, 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if got.MatureCuts != 1 || got.PairedDays != 1 || !got.Cuts[0].Start.Equal(at.Truncate(24*time.Hour).Add(24*time.Hour)) {
		t.Fatalf("mature cut: %+v", got)
	}
	if !got.LastCapture.Equal(at.Add(time.Hour)) {
		t.Fatalf("capture time: %v", got.LastCapture)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE ranking_snapshots SET model='obsolete' WHERE kind='huntqueue'`); err != nil {
		t.Fatal(err)
	}
	got, err = q.s.RankingEvaluationStatus(q.ctx, end, 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if got.IncompatibleDays != 1 || got.MatureCuts != 0 {
		t.Fatalf("other model counted as current: %+v", got)
	}
}

func TestRankingEvaluationRejectsLegacyUnpairedAndBrokenReads(t *testing.T) {
	q := newQueueTest(t)
	id := q.ids["acme"]
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO hunt_scores(program_id,day,score,fresh,competition,payout,response) VALUES (?,'2026-01-01',90,0,0,0,0)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO queue_scores(day,program_id,kind,value,score) VALUES ('2026-01-01',?,'domain','a.example.com',90)`, id); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	if err := q.s.SaveHuntScores(q.ctx, []HuntScore{{ProgramID: id, Detail: HuntDetail{At: at, Model: evaluationScoreModel, Preset: "balanced"}}}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(10*24*time.Hour), 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if got.LegacyDays != 1 || got.UnpairedDays != 1 || got.MatureCuts != 0 {
		t.Fatalf("invalid history admitted: %+v", got)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `ALTER TABLE ranking_snapshots RENAME TO ranking_snapshots_missing`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.RankingEvaluationStatus(q.ctx, at, 24*time.Hour, evaluationModels()); err == nil {
		t.Fatal("missing history was reported as zero")
	}
}

func TestHuntScoreSnapshotReplacesDayAndPreservesGateCurrency(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='USD'`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	later := HuntScore{ProgramID: q.ids["globex"], Detail: HuntDetail{At: at.Add(2 * time.Hour), Model: evaluationScoreModel, Preset: "balanced", Gate: "ignored", Score: 90}}
	if err := q.s.SaveHuntScores(q.ctx, []HuntScore{later}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.ScoresOn(q.ctx, "2026-01-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ProgramID != q.ids["globex"] || !got[0].GateKnown || got[0].Gate != "ignored" {
		t.Fatalf("stale or ungated history: %+v", got)
	}
	var currency string
	var n int
	if err := q.s.db.R.QueryRowContext(q.ctx, `SELECT currency FROM hunt_scores WHERE day='2026-01-01'`).Scan(&currency); err != nil {
		t.Fatal(err)
	}
	if err := q.s.db.R.QueryRowContext(q.ctx, `SELECT row_count FROM ranking_snapshots WHERE kind='huntscore' AND day='2026-01-01'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if currency != "USD" || n != 1 {
		t.Fatalf("currency/count = %s/%d", currency, n)
	}
}

func TestQueueSnapshotProgramCoverageTiesAndEmptyProvenance(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	rows := make([]HuntQueueRow, 400)
	for i := range rows {
		rows[i] = HuntQueueRow{ProgramID: q.ids["acme"], Kind: "domain", Value: time.Unix(int64(i), 0).UTC().Format("150405") + ".example.com", Score: 90}
	}
	rows = append(rows, HuntQueueRow{ProgramID: q.ids["globex"], Kind: "domain", Value: "b.example.net", Score: 60})
	evaluationSnapshot(t, q, at, rows)
	got, err := q.s.QueueOn(q.ctx, "2026-01-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].ProgramID != q.ids["globex"] || got[0].Value != "000000.example.com" {
		t.Fatalf("head loses programs or unstable ties: %+v", got)
	}
	if err := q.s.Write(q.ctx, func(tx *Tx) error {
		source, err := readQueueScoreSource(q.ctx, tx.tx)
		if err != nil {
			return err
		}
		return snapshotQueueHead(q.ctx, tx, nil, at.Add(2*time.Hour), source)
	}); err != nil {
		t.Fatal(err)
	}
	days, err := q.s.QueueDays(q.ctx)
	if err != nil || len(days) != 1 {
		t.Fatalf("empty run lost provenance: %v %v", days, err)
	}
	state, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(3*24*time.Hour), 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if state.MatureCuts != 1 || state.Cuts[0].HuntQueue.Rows != 0 {
		t.Fatalf("empty is not an observed snapshot: %+v", state)
	}
}

func TestEvaluationBountiesUseSnapshotCurrencyEligibleUniverseAndExactWindow(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='USD' WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='XYZ' WHERE handle='globex'`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	// A later listing's currency must not rewrite a past cut's denomination.
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='JPY' WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	insert := func(id int64, ref, when string, bounty float64) {
		t.Helper()
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,?,?,?,?,?)`, id, ref, when, bounty, when, when); err != nil {
			t.Fatal(err)
		}
	}
	insert(q.ids["acme"], "before", "2026-01-01T23:59:59Z", 1000)
	insert(q.ids["acme"], "start", "2026-01-02T00:00:00.000Z", 100)
	insert(q.ids["acme"], "end", "2026-01-03T00:00:00Z", 2000)
	insert(q.ids["globex"], "unknown", "2026-01-02T12:00:00Z", 10000)
	insert(q.ids["initech"], "outside-universe", "2026-01-02T12:00:00Z", 9000)
	got, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", at.Truncate(24*time.Hour).Add(24*time.Hour), at.Truncate(24*time.Hour).Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(got.USDByProgram[q.ids["acme"]]-100) > 1e-9 || len(got.USDByProgram) != 1 || got.ExcludedCurrencyReports != 1 || got.PaidReports != 2 || !got.PaidPrograms[q.ids["globex"]] {
		t.Fatalf("wrong outcome units/window/universe: %+v", got)
	}
}

func TestEmptyHuntScoreRunHasExplicitProvenance(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if err := q.s.SaveHuntScoresAt(q.ctx, nil, nil, at, evaluationScoreModel, "balanced"); err != nil {
		t.Fatal(err)
	}
	if err := q.s.Write(q.ctx, func(tx *Tx) error {
		source, err := readQueueScoreSource(q.ctx, tx.tx)
		if err != nil {
			return err
		}
		return snapshotQueueHead(q.ctx, tx, nil, at.Add(time.Hour), source)
	}); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(3*24*time.Hour), 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if got.LegacyDays != 0 || got.MatureCuts != 1 || got.Cuts[0].HuntScore.Rows != 0 {
		t.Fatalf("empty scoring run lost model provenance: %+v", got)
	}
}

func TestRankingEvaluationRejectsIncompleteSnapshotRows(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	evaluationSnapshot(t, q, at, []HuntQueueRow{{ProgramID: q.ids["acme"], Kind: "domain", Value: "a.example.com", Score: 70}})
	if _, err := q.s.db.W.ExecContext(q.ctx, `DELETE FROM queue_scores WHERE day='2026-01-01'`); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.RankingEvaluationStatus(q.ctx, at.Add(3*24*time.Hour), 24*time.Hour, evaluationModels())
	if err != nil {
		t.Fatal(err)
	}
	if got.IncompatibleDays != 1 || got.MatureCuts != 0 {
		t.Fatalf("missing snapshot rows became an empty valid queue: %+v", got)
	}
}

func TestEvaluationBountiesConvertsKnownCurrenciesBeforeComparison(t *testing.T) {
	q := newQueueTest(t)
	at := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency=CASE WHEN handle='acme' THEN 'USD' ELSE 'JPY' END`); err != nil {
		t.Fatal(err)
	}
	evaluationSnapshot(t, q, at, nil)
	for _, row := range []struct {
		id     int64
		amount float64
	}{{q.ids["acme"], 100}, {q.ids["globex"], 10000}} {
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,bounty,first_seen_at,updated_at) VALUES (?,'reward','2026-01-02T12:00:00Z',?,'2026-01-02T12:00:00Z','2026-01-02T12:00:00Z')`, row.id, row.amount); err != nil {
			t.Fatal(err)
		}
	}
	got, err := q.s.EvaluationBounties(q.ctx, "2026-01-01", at.Truncate(24*time.Hour).Add(24*time.Hour), at.Truncate(24*time.Hour).Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got.USDByProgram[q.ids["acme"]] != 100 || math.Abs(got.USDByProgram[q.ids["globex"]]-64) > 1e-9 || got.ExcludedCurrencyReports != 0 {
		t.Fatalf("native currencies compared at face value: %+v", got)
	}
}
