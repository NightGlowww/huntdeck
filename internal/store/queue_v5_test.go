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

func TestHiddenHacktivityDoesNotTriggerFalseLowYield(t *testing.T) {
	q := newQueueTest(t)
	now := q.s.Now()
	nowTS := ts(now)
	q.seed(t, []queueSeed{
		{"acme", "domain", "app.example.com", 80, "", now},
	})
	pid := q.ids["acme"]

	if _, err := q.s.db.W.ExecContext(q.ctx,
		`INSERT INTO program_public_stats (program_id, captured_at, reports_90d) VALUES (?, ?, 340)`,
		pid, nowTS); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`UPDATE programs SET stats_at=?, resolutions_synced_at=? WHERE id=?`,
		nowTS, nowTS, pid); err != nil {
		t.Fatal(err)
	}

	// No rows in resolved_reports means Hacktivity resolutions may be hidden.
	sd, err := q.s.ScoreData(q.ctx, now.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	var sp *ScoreProgram
	for i := range sd.Programs {
		if sd.Programs[i].ID == pid {
			sp = &sd.Programs[i]
			break
		}
	}
	if sp == nil {
		t.Fatalf("program %d missing from ScoreData", pid)
	}
	if sp.Resolved90d != nil {
		t.Fatalf("Resolved90d = %d, want nil when resolved_reports is empty", *sp.Resolved90d)
	}
	qps, _, _, err := q.s.queuePrograms(q.ctx, now, q.s.db.R)
	if err != nil {
		t.Fatal(err)
	}
	if qps[pid] == nil || qps[pid].LowAcceptanceYield {
		t.Fatalf("LowAcceptanceYield = %v, want false when resolved_reports is empty", qps[pid].LowAcceptanceYield)
	}

	// Once an older resolved_reports row exists, Hacktivity is known to be shared.
	oldTS := ts(now.AddDate(0, 0, -200))
	recentTS := ts(now.AddDate(0, 0, -10))
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`INSERT INTO resolved_reports (program_id, report_id, resolved_at, action, first_seen_at, updated_at)
		 VALUES (?, 'r-old', ?, 'resolved', ?, ?)`,
		pid, oldTS, oldTS, oldTS); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx,
		`INSERT INTO disclosed_reports (program_id, report_id, title, disclosed_at, url, first_seen_at, updated_at)
		 VALUES (?, 'd-1', 'Disclosed sample', ?, 'https://example.com/reports/d-1', ?, ?)`,
		pid, recentTS, recentTS, recentTS); err != nil {
		t.Fatal(err)
	}

	sd, err = q.s.ScoreData(q.ctx, now.AddDate(0, 0, -90))
	if err != nil {
		t.Fatal(err)
	}
	sp = nil
	for i := range sd.Programs {
		if sd.Programs[i].ID == pid {
			sp = &sd.Programs[i]
			break
		}
	}
	if sp == nil || sp.Resolved90d == nil || *sp.Resolved90d != 1 {
		t.Fatalf("Resolved90d = %+v, want 1 (0 resolved_90d + 1 disclosed_90d)", sp)
	}
	qps, _, _, err = q.s.queuePrograms(q.ctx, now, q.s.db.R)
	if err != nil {
		t.Fatal(err)
	}
	if qps[pid] == nil || !qps[pid].LowAcceptanceYield {
		t.Fatalf("LowAcceptanceYield = %v, want true when 1/340 < 12%%", qps[pid].LowAcceptanceYield)
	}
}

func TestScanCandidatesRespectPolicyBans(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := t.Context()

	type progSpec struct {
		handle string
		policy string
		target string
	}
	specs := []progSpec{
		{handle: "rate-limit", policy: "Do not run automated scanners above 5 req/s.", target: "allowed.example.com"},
		{handle: "ban-ai", policy: "We prohibit any AI agents from testing example.net.", target: "noai.example.net"},
		{handle: "ban-auto", policy: "Please do not run automated scanners against example.org.", target: "noauto.example.org"},
		{handle: "ban-auth", policy: "Authenticated testing is not allowed.", target: "noauth.example.com"},
	}
	if err := s.Write(ctx, func(tx *Tx) error {
		for _, sp := range specs {
			pid, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle: sp.handle, Name: sp.handle, State: "open", OffersBounty: true, Policy: sp.policy,
			})
			if err != nil {
				return err
			}
			eid, err := tx.InsertEntry(ctx, pid, sp.target, "h1", platform.ScopeEntry{
				Identifier: sp.target, AssetType: scope.AssetDomain, InScope: true,
			}, false)
			if err != nil {
				return err
			}
			if err := tx.ReplaceTargets(ctx, eid, scope.Targets(scope.AssetDomain, sp.target)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ScanCandidates(ctx, []string{scope.AssetDomain}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "allowed.example.com" {
		t.Fatalf("ScanCandidates = %+v, want only allowed.example.com", got)
	}
}
