package store

import (
	"database/sql"
	"math"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/testability"
)

func TestQueueRewardPrefersObservedAvgBounty(t *testing.T) {
	p := &queueProgram{
		OffersBounty:  true,
		Currency:      "USD",
		StatsCurrency: "USD",
		AvgBounty:     sql.NullFloat64{Float64: 250, Valid: true},
		Rewards: []platform.RewardRow{{
			Scope:    "All",
			Medium:   platform.RewardRange{Min: 1000, Max: 2000},
			High:     platform.RewardRange{Min: 4000, Max: 6000},
			Critical: platform.RewardRange{Max: 100000},
		}},
	}
	amount, typical, known, eligible, _, basis := queueReward(p, "api.example.com", []queueScopeEvidence{
		{Identifier: "api.example.com", Severity: "critical", Bounty: true},
	})
	if !known || !eligible || basis != "target" || amount != 100000 || math.Abs(typical-250) > 1e-9 {
		t.Fatalf("got amount=%v typical=%v known=%v eligible=%v basis=%q, want 100000/250", amount, typical, known, eligible, basis)
	}

	// Observed average is capped at the target's maximum award.
	lowCapAmount, lowCapTypical, _, _, _, _ := queueReward(p, "api.example.com", []queueScopeEvidence{
		{Identifier: "api.example.com", Severity: "critical", Bounty: true},
	})
	p.AvgBounty = sql.NullFloat64{Float64: 200000, Valid: true}
	amount2, typical2, _, _, _, _ := queueReward(p, "api.example.com", []queueScopeEvidence{
		{Identifier: "api.example.com", Severity: "critical", Bounty: true},
	})
	if lowCapAmount != 100000 || lowCapTypical != 250 || amount2 != 100000 || typical2 != 100000 {
		t.Fatalf("avg cap wrong: first=(%v,%v) second=(%v,%v)", lowCapAmount, lowCapTypical, amount2, typical2)
	}
}

func TestQueueReadyFilterMaterialisedAndFresh(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	q.seed(t, []queueSeed{
		{"acme", "domain", "ready.example.com", 80, "", now},
		{"initech", "domain", "blocked.example.net", 80, "", now},
	})
	// Make acme ready via self-signup policy; make initech blocked by phone/OTP requirement.
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET policy='Self-register a free account to test.' WHERE id=?`, q.ids["acme"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET policy='Phone number is required for SMS OTP verification.' WHERE id=?`, q.ids["initech"]); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET policy='Authenticated testing is not allowed.' WHERE id=?`, q.ids["globex"]); err != nil {
		t.Fatal(err)
	}

	// Fresh CLI path.
	freshReady, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{Ready: true}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshReady) != 1 || freshReady[0].Value != "ready.example.com" || !freshReady[0].Ready {
		t.Fatalf("fresh Ready filter = %+v, want only ready.example.com", freshReady)
	}
	// Empty Ready match must never fall back.
	freshEmpty, err := q.s.QueueCandidatesFiltered(q.ctx, QueueFilter{Platform: "bugcrowd", Ready: true}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshEmpty) != 0 {
		t.Fatalf("fresh Ready empty fallback returned %+v", freshEmpty)
	}

	// Materialised path.
	if err := q.s.RefreshHuntQueue(q.ctx, now); err != nil {
		t.Fatal(err)
	}
	rows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{Ready: true}, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != "ready.example.com" || !rows[0].Ready {
		t.Fatalf("HuntQueueTop Ready = %+v, want only ready.example.com", rows)
	}
	count, _, err := q.s.HuntQueueCount(q.ctx, QueueFilter{Ready: true})
	if err != nil || count != 1 {
		t.Fatalf("HuntQueueCount Ready = %d, %v (want 1)", count, err)
	}
	facets, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{Ready: true})
	if err != nil || facets.Total != 1 {
		t.Fatalf("HuntQueueFacets Ready = %+v, %v (want Total=1)", facets, err)
	}
	emptyRows, _, err := q.s.HuntQueueTop(q.ctx, QueueFilter{Platform: "bugcrowd", Ready: true}, 20, 0)
	if err != nil || len(emptyRows) != 0 {
		t.Fatalf("HuntQueueTop empty Ready fallback = %+v, %v", emptyRows, err)
	}
}

func TestProgramDetailExposesTestabilitySurfaceAndNewRoots(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()
	if err := s.Write(ctx, func(tx *Tx) error {
		pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
			Handle: "alpha", Name: "Alpha", State: "open", OffersBounty: true, Currency: "USD",
			Policy: "Create your own test accounts on our sandbox environment.",
		})
		if err != nil {
			return err
		}
		recentAt := now.AddDate(0, 0, -10)
		oldAt := now.AddDate(0, 0, -150)
		// 1 old apex + 1 new root apex + 1 redundant subdomain on the old apex.
		e1, err := tx.InsertEntry(ctx, pid, "old", "h1", platform.ScopeEntry{
			Identifier: "old.example.com", AssetType: scope.AssetDomain, InScope: true, CreatedAt: &oldAt,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, e1, []scope.Target{{Kind: scope.KindDomain, Value: "old.example.com", Host: "old.example.com", Apex: "example.com"}}); err != nil {
			return err
		}
		e2, err := tx.InsertEntry(ctx, pid, "sub", "h1", platform.ScopeEntry{
			Identifier: "sub.example.com", AssetType: scope.AssetDomain, InScope: true, CreatedAt: &recentAt,
		}, false)
		if err != nil {
			return err
		}
		if err := tx.ReplaceTargets(ctx, e2, []scope.Target{{Kind: scope.KindDomain, Value: "sub.example.com", Host: "sub.example.com", Apex: "example.com"}}); err != nil {
			return err
		}
		e3, err := tx.InsertEntry(ctx, pid, "new", "h1", platform.ScopeEntry{
			Identifier: "api.newbrand.example", AssetType: scope.AssetDomain, InScope: true, CreatedAt: &recentAt,
		}, false)
		if err != nil {
			return err
		}
		return tx.ReplaceTargets(ctx, e3, []scope.Target{{Kind: scope.KindDomain, Value: "api.newbrand.example", Host: "api.newbrand.example", Apex: "newbrand.example"}})
	}); err != nil {
		t.Fatal(err)
	}
	d, err := s.Program(ctx, "hackerone", "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if d.Testability.Verdict != testability.VerdictGo || !d.Testability.Ready || !d.Testability.SandboxOrAPIDocs {
		t.Fatalf("unexpected testability: %+v", d.Testability)
	}
	if d.NewRoots90d != 1 {
		t.Fatalf("NewRoots90d = %d, want 1", d.NewRoots90d)
	}
	if d.EffectiveInScope != 3 {
		t.Fatalf("EffectiveInScope = %d, want 3", d.EffectiveInScope)
	}
}

func TestLatestScoreRun(t *testing.T) {
	q := newQueueTest(t)
	day, model, err := q.s.LatestScoreRun(q.ctx)
	if err != nil || day != "" || model != "" {
		t.Fatalf("empty LatestScoreRun = (%q, %q, %v), want empty", day, model, err)
	}
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	if err := q.s.SaveHuntScoresAt(q.ctx, []HuntScore{
		{ProgramID: q.ids["acme"], Detail: HuntDetail{Score: 70, Model: "huntscore-v5", Preset: "balanced", At: at}},
	}, nil, at, "huntscore-v5", "balanced"); err != nil {
		t.Fatal(err)
	}
	day, model, err = q.s.LatestScoreRun(q.ctx)
	if err != nil || day != "2026-11-20" || model != "huntscore-v5" {
		t.Fatalf("LatestScoreRun = (%q, %q, %v), want (2026-11-20, huntscore-v5, nil)", day, model, err)
	}
}
