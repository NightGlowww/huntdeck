package store

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func queueV2Programs(t *testing.T, q *queueTest) {
	t.Helper()
	for _, id := range q.ids {
		if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET bounty_max=10000,currency='USD',rewards='[{"scope":"","low":{"max":100},"critical":{"max":10000}}]' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO hunt_scores(program_id,day,score,fresh,competition,payout,response,fresh_weighted) VALUES(?,?,70,0,70,70,70,0)`, id, q.s.Now().UTC().Format(time.DateOnly)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE scope_entries SET max_severity='critical'`); err != nil {
		t.Fatal(err)
	}
}

func TestQueueV2OnePerProgramPagesTheWholeFilteredSet(t *testing.T) {
	q := newQueueTest(t)
	var seeds []queueSeed
	now := q.s.Now()
	for i := 0; i < 40; i++ {
		seeds = append(seeds, queueSeed{"acme", "domain", fmt.Sprintf("a%02d.example.com", i), 100 - float64(i)/10, "", now})
	}
	seeds = append(seeds, queueSeed{"globex", "domain", "b.example.net", 60, "", now}, queueSeed{"initech", "domain", "c.example.org", 50, "", now})
	q.seed(t, seeds)
	filter := QueueFilter{OnePerProgram: true}
	count, _, err := q.s.HuntQueueCount(q.ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := q.s.HuntQueueTop(q.ctx, filter, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 || len(rows) != 3 {
		t.Fatalf("distinct count=%d returned=%d, want three even behind forty targets", count, len(rows))
	}
	page, _, err := q.s.HuntQueueTop(q.ctx, filter, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].Handle != "globex" {
		t.Fatalf("page two=%v, want globex", page)
	}
	filter.Program = "bugcrowd/initech"
	rows, _, err = q.s.HuntQueueTop(q.ctx, filter, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	count, _, err = q.s.HuntQueueCount(q.ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Handle != "initech" || rows[0].Name != "initech" || count != 1 {
		t.Fatalf("project filter: rows=%+v count=%d", rows, count)
	}
	filter.Program = "hackerone/' OR 1=1 --"
	rows, _, err = q.s.HuntQueueTop(q.ctx, filter, 5, 0)
	if err != nil || len(rows) != 0 {
		t.Fatalf("program must be bound: %v %v", rows, err)
	}
}

func TestQueueV2ImmediatelyRejectsStaleEligibility(t *testing.T) {
	for _, test := range []struct{ name, change, gate string }{
		{"ignored", `UPDATE programs SET ignored=1 WHERE handle='acme'`, "ignored"},
		{"paused", `UPDATE programs SET state='paused' WHERE handle='acme'`, "paused_or_closed"},
		{"removed", `UPDATE programs SET removed_at='2026-01-01' WHERE handle='acme'`, "removed"},
		{"invite", `UPDATE programs SET invite_pending=1 WHERE handle='acme'`, "invite_pending"},
		{"scope removed", `UPDATE scope_entries SET removed_at='2026-01-01'`, "scope_unavailable"},
		{"out of scope", `UPDATE scope_entries SET in_scope=0`, "scope_unavailable"},
		{"score removed", `DELETE FROM target_scores`, "scope_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := newQueueTest(t)
			q.seed(t, []queueSeed{{"acme", "domain", "live.example.com", 80, "", q.s.Now()}})
			if _, err := q.s.db.W.ExecContext(q.ctx, test.change); err != nil {
				t.Fatal(err)
			}
			for _, one := range []bool{false, true} {
				f := QueueFilter{OnePerProgram: one, Program: "hackerone/acme"}
				rows, _, err := q.s.HuntQueueTop(q.ctx, f, 5, 0)
				if err != nil {
					t.Fatal(err)
				}
				n, _, err := q.s.HuntQueueCount(q.ctx, f)
				if err != nil || n != 0 || len(rows) != 0 {
					t.Fatalf("stale recommendation: %d rows count=%d error=%v", len(rows), n, err)
				}
			}
			gated, err := q.s.HuntQueueGated(q.ctx, QueueFilter{Program: "hackerone/acme"}, 5)
			if err != nil || len(gated) != 1 || gated[0].Gate != test.gate {
				t.Fatalf("gate=%+v error=%v", gated, err)
			}
			n, err := q.s.HuntQueueGatedCount(q.ctx, QueueFilter{Program: "hackerone/acme"})
			if err != nil || n != 1 {
				t.Fatalf("gated count=%d %v", n, err)
			}
		})
	}
}

func TestQueueV2TargetRewardUsesEligibilityAndSeverity(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "url", "https://low.example.com", 80, "", now}, {"acme", "url", "https://unpaid.example.com", 60, "", now}})
	queueV2Programs(t, q)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE scope_entries SET max_severity='low' WHERE identifier='https://low.example.com'`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE scope_entries SET bounty_eligible=0 WHERE identifier='https://unpaid.example.com'`); err != nil {
		t.Fatal(err)
	}
	rows, err := q.s.QueueCandidates(q.ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d", len(rows))
	}
	for _, row := range rows {
		res := huntqueue.Score(row.ScoringInputs(now))
		if strings.Contains(row.Value, "unpaid") {
			if row.PayoutUSD != 0 || !row.PayoutKnown || row.BountyEligible {
				t.Fatalf("unpaid=%+v", row)
			}
			if strings.Contains(strings.Join(huntqueue.English(res.Reasons), " "), "pays up to") {
				t.Fatal("unpaid target claims a reward")
			}
		} else if row.PayoutUSD != 100 || !row.PayoutKnown {
			t.Fatalf("low target inherited critical reward: %+v", row)
		}
	}
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	paid, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{BountyOnly: true}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(paid) != 1 || paid[0].Value != "https://low.example.com" {
		t.Fatalf("target bounty filter=%+v", paid)
	}
}

func TestQueueV2LoadsPersonalEvidenceAndExplainsExactly(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "domain", "a.example.com", 80, "", now}, {"initech", "domain", "b.example.net", 80, "", now}})
	queueV2Programs(t, q)
	for _, x := range []struct {
		name  string
		valid int
	}{{"acme", 100}, {"initech", 0}} {
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO program_user_stats(program_id,captured_at,reports,valid_reports,bounty_earned) VALUES(?,?,100,?,0)`, q.ids[x.name], ts(now), x.valid); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	rows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Handle != "acme" || rows[0].Score <= rows[1].Score {
		t.Fatalf("personal ordering=%+v", rows)
	}
	for _, r := range rows {
		product := 100.0
		for _, f := range r.Factors {
			product *= f.Effect
		}
		if math.Abs(product-r.Score) > 0.051 || r.Score > 100 {
			t.Fatalf("score %.1f factors %.4f", r.Score, product)
		}
	}
	fresh, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{Program: "hackerone/acme"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 1 || huntqueue.Score(fresh[0].ScoringInputs(now)).Score != rows[0].Score {
		t.Fatal("fresh and materialized inputs disagree")
	}
}

func TestQueueV2CandidateCoverageSurvivesLargeProgram(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	var seeds []queueSeed
	for i := 0; i < 2000; i++ {
		seeds = append(seeds, queueSeed{"acme", "domain", fmt.Sprintf("a%04d.example.com", i), 90, "", now})
	}
	seeds = append(seeds, queueSeed{"initech", "domain", "b.example.net", 60, "", now})
	q.seed(t, seeds)
	queueV2Programs(t, q)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET rewards='[{"scope":"","critical":{"max":100}}]' WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	top, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{OnePerProgram: true}, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 2 || top[0].Handle != "initech" {
		t.Fatalf("better small program lost: %+v", top)
	}
	coverage, err := q.s.HuntQueueCoverage(q.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !coverage.Known || coverage.ModelVersion != huntqueue.ModelVersion || coverage.Candidates != 2001 || coverage.Retained != 2000 || coverage.Truncated != 1 || coverage.CandidatePrograms != 2 || coverage.RetainedPrograms != 2 {
		t.Fatalf("coverage=%+v", coverage)
	}
	first, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{OnePerProgram: true}, 2)
	if err != nil {
		t.Fatal(err)
	}
	second, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{OnePerProgram: true}, 2)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(rows []QueueInput) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.Platform+"/"+r.Handle+"/"+r.Value)
		}
		return out
	}
	if !slices.Equal(keys(first), keys(second)) {
		t.Fatal("ties or map iteration changed ordering")
	}
}

func TestQueueV2EmptyBuildHasProvenance(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	at, err := q.s.HuntQueueBuiltAt(q.ctx)
	if err != nil || at.IsZero() {
		t.Fatalf("empty built queue appears unbuilt: %v %v", at, err)
	}
	c, err := q.s.HuntQueueCoverage(q.ctx)
	if err != nil || !c.Known || c.Candidates != 0 {
		t.Fatalf("empty coverage=%+v %v", c, err)
	}
}

func TestQueueV2NormalizesProgramsNotTheirTargetCounts(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET platform='hackerone',disclosures_synced_at=?`, ts(now)); err != nil {
		t.Fatal(err)
	}
	if err := q.s.Write(q.ctx, func(tx *Tx) error {
		id, err := tx.UpsertProgram(q.ctx, "hackerone", platform.Program{Handle: "unknown", Name: "unknown", State: "open", OffersBounty: true})
		q.ids["unknown"] = id
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var rows []queueSeed
	for _, name := range []string{"acme", "globex", "initech", "unknown"} {
		rows = append(rows, queueSeed{name, "domain", name + ".example.com", 70, "", now})
	}
	q.seed(t, rows)
	queueV2Programs(t, q)
	for i, name := range []string{"acme", "globex", "initech"} {
		for j := 0; j < i; j++ {
			if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO disclosed_reports(program_id,report_id,title,disclosed_at,url,first_seen_at,updated_at) VALUES(?,?,'fixture',?,'https://example.com/report',?,?)`, q.ids[name], fmt.Sprint(j), ts(now), ts(now), ts(now)); err != nil {
				t.Fatal(err)
			}
		}
		accepted := now.Add(-24 * time.Hour)
		submitted := accepted.Add(-time.Duration(i) * 24 * time.Hour)
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO accepted_reports(program_id,report_id,submitted_at,accepted_at,first_seen_at,updated_at) VALUES(?,'fixture',?,?,?,?)`, q.ids[name], ts(submitted), ts(accepted), ts(now), ts(now)); err != nil {
			t.Fatal(err)
		}
	}
	candidates, err := q.s.QueueCandidates(q.ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]QueueInput{}
	for _, r := range candidates {
		byName[r.Handle] = r
	}
	for _, name := range []string{"acme", "globex", "initech"} {
		r := byName[name]
		if !r.DupRankKnown || !r.SpeedRankKnown || r.DupSamples != 3 || r.SpeedSamples != 3 {
			t.Fatalf("normalization evidence missing for %s", name)
		}
	}
	if byName["unknown"].DisclosuresKnown || byName["unknown"].DupRankKnown {
		t.Fatal("unknown disclosure coverage was assigned a measured rank")
	}
	if !(byName["acme"].DupRank > byName["globex"].DupRank && byName["globex"].DupRank > byName["initech"].DupRank) {
		t.Fatal("known disclosure ordering lost")
	}
	if !byName["acme"].SpeedKnown || byName["acme"].SpeedDays != 0 {
		t.Fatal("same-day acceptance lost")
	}
	// A single scope entry can expand into many targets; it must remain one
	// observation in the platform's program-level comparison cohort.
	for i := 0; i < 40; i++ {
		value := fmt.Sprintf("extra-%02d.example.com", i)
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO target_scores(program_id,kind,value,apex,bounty,added_at,score,reasons) VALUES(?,'domain',?,'',1,?,70,'[]')`, q.ids["acme"], value, ts(now)); err != nil {
			t.Fatal(err)
		}
		if _, err := q.s.db.W.ExecContext(q.ctx, `INSERT INTO scope_targets(scope_entry_id,program_id,kind,value,host,apex) SELECT id,program_id,'domain',?,'','' FROM scope_entries WHERE identifier='acme.example.com' AND entry_key LIKE 'queue-%'`, value); err != nil {
			t.Fatal(err)
		}
	}
	expanded, err := q.s.QueueCandidates(q.ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range expanded {
		previous := byName[r.Handle]
		if r.DupSamples != previous.DupSamples || r.DupRank != previous.DupRank || r.SpeedRank != previous.SpeedRank {
			t.Fatal("target fan-out changed program percentile")
		}
	}
}

func TestQueueV2UnknownCurrencyNeverClaimsDollarReward(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "domain", "unknown.example.com", 80, "", now}})
	queueV2Programs(t, q)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET currency='XYZ' WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	candidates, err := q.s.QueueCandidates(q.ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].PayoutUSD != 0 || candidates[0].PayoutKnown || candidates[0].PayoutBasis != "unknown_currency" {
		t.Fatal("unsupported unit converted at face value")
	}
	res := huntqueue.Score(candidates[0].ScoringInputs(now))
	for _, reason := range res.Reasons {
		if reason.Key == "pays up to $%s" {
			t.Fatal("unsupported currency rendered as dollars")
		}
	}
}

func TestQueueV2GateBreakdownUsesCurrentGates(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "domain", "a.example.com", 80, "", now}, {"initech", "domain", "b.example.net", 70, "", now}})
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET ignored=1 WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET state='paused' WHERE handle='initech'`); err != nil {
		t.Fatal(err)
	}
	counts, err := q.s.HuntQueueGateCounts(q.ctx, QueueFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if counts["ignored"] != 1 || counts["paused_or_closed"] != 1 || len(counts) != 2 {
		t.Fatalf("current gate groups collapsed: %v", counts)
	}
	counts, err = q.s.HuntQueueGateCounts(q.ctx, QueueFilter{Program: "bugcrowd/initech"})
	if err != nil || len(counts) != 1 || counts["paused_or_closed"] != 1 {
		t.Fatalf("program gate groups=%v %v", counts, err)
	}
}

func TestQueueV2UnknownTestingRulesKeepAccessUncertain(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "domain", "a.example.com", 80, "", now}})
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET req_known=1,testing_known=0 WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	rows, err := q.s.QueueCandidates(q.ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AccessKnown {
		t.Fatal("unknown testing rules were treated as fully known access")
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET testing_known=1 WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	known, err := q.s.QueueCandidates(q.ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 1 || !known[0].AccessKnown || huntqueue.Score(known[0].ScoringInputs(now)).Score <= huntqueue.Score(rows[0].ScoringInputs(now)).Score {
		t.Fatal("known empty requirements should improve readiness")
	}
}

func TestQueueV2PayingPreservesProgramContract(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{{"acme", "domain", "paid.example.com", 80, "", now}, {"acme", "domain", "unpaid.example.com", 60, "", now}})
	queueV2Programs(t, q)
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE scope_entries SET bounty_eligible=0 WHERE identifier='unpaid.example.com'`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE target_scores SET bounty=0 WHERE value='unpaid.example.com'`); err != nil {
		t.Fatal(err)
	}
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	filter := QueueFilter{Program: "hackerone/acme", Paying: true}
	saved, _, err := q.s.HuntQueueTop(q.ctx, filter, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	count, _, err := q.s.HuntQueueCount(q.ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 2 || count != 2 {
		t.Fatalf("paying changed from programs to targets: rows=%d count=%d", len(saved), count)
	}
	fresh, err := q.s.QueueCandidatesFiltered(q.ctx, filter, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 2 {
		t.Fatalf("fresh paying changed contract: %d rows", len(fresh))
	}
	for _, in := range fresh {
		if !in.ProgramPays {
			t.Fatal("program-level payment evidence was not loaded")
		}
	}
	for _, paying := range []bool{false, true} {
		eligible := QueueFilter{Program: "hackerone/acme", Paying: paying, BountyOnly: true}
		rows, _, err := q.s.HuntQueueTop(q.ctx, eligible, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		count, _, err := q.s.HuntQueueCount(q.ctx, eligible)
		if err != nil {
			t.Fatal(err)
		}
		candidates, err := q.s.QueueCandidatesFiltered(q.ctx, eligible, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Value != "paid.example.com" || count != 1 || len(candidates) != 1 || candidates[0].Value != "paid.example.com" {
			t.Fatal("target bounty filter or combined filter changed selection")
		}
	}

	for _, r := range saved {
		if r.Value == "unpaid.example.com" {
			for _, reason := range r.Reasons {
				if reason.Key == "pays up to $%s" || reason.Key == "program-wide ceiling $%s: target reward unconfirmed" {
					t.Fatal("compatibility restored a false payout claim")
				}
			}
		}
	}
}
