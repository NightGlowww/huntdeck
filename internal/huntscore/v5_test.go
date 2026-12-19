package huntscore

import (
	"math"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestV5TopMetricIgnoresStaleHighStatsOnCappedOrPausedTable(t *testing.T) {
	capped := prog(1, "hackerone")
	capped.Rewards = []platform.RewardRow{{Scope: "All", Critical: platform.RewardRange{Max: 50}}}
	capped.StatsTopBounty = ptr(50000.0)
	if v, cur, ok := topMetric(capped); !ok || cur != "USD" || v != 50 {
		t.Fatalf("capped table topMetric = (%v, %q, %v), want (50, USD, true)", v, cur, ok)
	}

	paused := prog(2, "hackerone")
	paused.Rewards = []platform.RewardRow{{Scope: "All", Critical: platform.RewardRange{Max: 5000}}}
	paused.TemporaryBountyPause = true
	paused.StatsTopBounty = ptr(50000.0)
	if v, cur, ok := topMetric(paused); !ok || cur != "USD" || v != 5000 {
		t.Fatalf("paused table topMetric = (%v, %q, %v), want (5000, USD, true)", v, cur, ok)
	}

	skewed := prog(3, "hackerone")
	skewed.Rewards = []platform.RewardRow{{Scope: "All", Critical: platform.RewardRange{Max: 500}}}
	skewed.StatsTopBounty = ptr(50000.0)
	if v, cur, ok := topMetric(skewed); !ok || cur != "USD" || v != 500 {
		t.Fatalf("10x+ stale stats topMetric = (%v, %q, %v), want (500, USD, true)", v, cur, ok)
	}

	// Higher listed TopBounty still extends the table (normal active case).
	listedMore := prog(4, "yeswehack")
	listedMore.Rewards = []platform.RewardRow{{Scope: "All", Critical: platform.RewardRange{Max: 2500}}}
	listedMore.TopBounty = ptr(5000.0)
	if v, cur, ok := topMetric(listedMore); !ok || cur != "USD" || v != 5000 {
		t.Fatalf("listed top beyond table = (%v, %q, %v), want (5000, USD, true)", v, cur, ok)
	}
}

func TestV5FreshApexDecayRegionalDiscountAndNewAtGuard(t *testing.T) {
	manySameApex := prog(1, "hackerone")
	distinctApex := prog(2, "hackerone")
	coveredProg := prog(3, "hackerone")
	oldScopeGuard := prog(4, "hackerone")
	oldScopeGuard.NewAt = ptr(days(2))
	oldScopeGuard.EarliestScopeAt = days(60)
	manyReportsGuard := prog(5, "hackerone")
	manyReportsGuard.NewAt = ptr(days(2))
	manyReportsGuard.TotalReports = ptr(10)
	trulyNew := prog(6, "hackerone")
	trulyNew.NewAt = ptr(days(2))

	d := store.ScoreData{
		Programs: []store.ScoreProgram{manySameApex, distinctApex, coveredProg, oldScopeGuard, manyReportsGuard, trulyNew},
		Recent: []store.ScoreEntry{
			{ProgramID: 1, Identifier: "a.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "example.com"},
			{ProgramID: 1, Identifier: "b.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "example.com"},
			{ProgramID: 1, Identifier: "c.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "example.com"},
			{ProgramID: 1, Identifier: "d.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "example.com"},
			{ProgramID: 2, Identifier: "a.one.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "one.example"},
			{ProgramID: 2, Identifier: "b.two.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "two.example"},
			{ProgramID: 2, Identifier: "c.three.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "three.example"},
			{ProgramID: 2, Identifier: "d.four.example", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "four.example"},
			{ProgramID: 3, Identifier: "gw.euce1.example.com", AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), Apex: "example.com", CoveredByWildcard: true, RegionalShard: true},
		},
	}
	s := score(t, d)
	if part(s[1], Fresh).Score >= part(s[2], Fresh).Score {
		t.Errorf("same-apex additions (%v) should decay below distinct apexes (%v)", part(s[1], Fresh).Score, part(s[2], Fresh).Score)
	}
	wantCovered := round1(saturate(decay(days(0).Sub(days(1)), 14)*assetWeight(scope.AssetDomain)*0.25, 8))
	if math.Abs(part(s[3], Fresh).Score-wantCovered) > 0.2 {
		t.Errorf("covered/regional fresh score = %v, want ~%v", part(s[3], Fresh).Score, wantCovered)
	}
	for _, id := range []int64{4, 5} {
		f := part(s[id], Fresh)
		if f.Score != 0 || strings.Contains(strings.Join(f.Reasons, "|"), "New program, launched") {
			t.Errorf("program %d falsely credited NewAt launch: %+v", id, f)
		}
	}
	if f := part(s[6], Fresh); f.Score <= 0 || !strings.Contains(strings.Join(f.Reasons, "|"), "New program, launched") {
		t.Errorf("truly new program lost launch freshness: %+v", f)
	}
}

func TestV5ScopeSurfaceUsesEffectiveInScope(t *testing.T) {
	sharded := prog(1, "hackerone")
	sharded.InScope = 173
	sharded.Wildcards = 3
	sharded.Domains = 170
	sharded.EffectiveInScope = 18

	clean := prog(2, "hackerone")
	clean.InScope = 18
	clean.Wildcards = 3
	clean.Domains = 15

	if got, want := scopeSurface(sharded), scopeSurface(clean); got != want {
		t.Fatalf("sharded scopeSurface = %v, want %v (same as clean effective scope)", got, want)
	}
}

func TestV5CompetitionLowYieldAndFortress(t *testing.T) {
	lowTotal := prog(1, "hackerone")
	lowTotal.TotalReports = ptr(25)
	lowTotal.AcceptedTotal = ptr(1)

	low90d := prog(2, "hackerone")
	low90d.Reports90d = ptr(604)
	low90d.Resolved90d = ptr(47)

	fortressPaid := prog(3, "hackerone")
	fortressPaid.Reports90d = ptr(10)
	fortressPaid.PaidTotal = ptr(600000.0)

	normal := prog(4, "hackerone")
	normal.Reports90d = ptr(10)

	privateBig := prog(5, "hackerone")
	privateBig.Private = true
	privateBig.Reports90d = ptr(10)
	privateBig.PaidTotal = ptr(600000.0)

	s := score(t, store.ScoreData{Programs: []store.ScoreProgram{lowTotal, low90d, fortressPaid, normal, privateBig}})
	for _, id := range []int64{1, 2} {
		c := part(s[id], Competition)
		if !c.Known || c.Score > 22 {
			t.Errorf("low-yield program %d competition = %+v, want Known=true Score<=22", id, c)
		}
		if !strings.Contains(strings.Join(c.Reasons, "|"), "Low acceptance yield suggests heavy duplicate or rejection rate") {
			t.Errorf("low-yield program %d missing reason: %q", id, c.Reasons)
		}
	}
	fc, nc := part(s[3], Competition), part(s[4], Competition)
	if nc.Score-fc.Score < 11.9 || !strings.Contains(strings.Join(fc.Reasons, "|"), "Mature, heavily hunted program") {
		t.Errorf("fortress penalty missing or too small: fortress=%+v normal=%+v", fc, nc)
	}
	if strings.Contains(strings.Join(part(s[5], Competition).Reasons, "|"), "Mature, heavily hunted program") {
		t.Errorf("private program should not receive public fortress penalty: %+v", part(s[5], Competition))
	}
}

func TestV5PayoutWeightsPausedCapAndSkew(t *testing.T) {
	// Test weights 0.15/0.45/0.40 via two programs where paid90+avg beat top-heavy.
	highTopOnly := prog(1, "hackerone")
	highTopOnly.TopBounty = ptr(100000.0)
	highTopOnly.Paid90d = ptr(1000.0)
	highTopOnly.AvgBounty = ptr(500.0)

	highActive := prog(2, "hackerone")
	highActive.TopBounty = ptr(10000.0)
	highActive.Paid90d = ptr(100000.0)
	highActive.AvgBounty = ptr(5000.0)

	pausedCap := prog(3, "hackerone")
	pausedCap.Rewards = []platform.RewardRow{{Scope: "All", Critical: platform.RewardRange{Max: 50}}}
	pausedCap.Paid90d = ptr(10000.0)
	pausedCap.AvgBounty = ptr(1000.0)

	skewed := prog(4, "hackerone")
	skewed.TopBounty = ptr(100000.0)
	skewed.Paid90d = ptr(10000.0)
	skewed.AvgBounty = ptr(250.0)

	s := score(t, store.ScoreData{Programs: []store.ScoreProgram{highTopOnly, highActive, pausedCap, skewed}})
	if part(s[2], Payout).Score <= part(s[1], Payout).Score {
		t.Errorf("active payer (%v) should outscore top-heavy (%v)", part(s[2], Payout).Score, part(s[1], Payout).Score)
	}
	if r := strings.Join(part(s[3], Payout).Reasons, "|"); !strings.Contains(r, "Bounty table capped at token amounts or temporarily paused") {
		t.Errorf("capped $50 table missing penalty reason: %q", r)
	}
	if r := strings.Join(part(s[4], Payout).Reasons, "|"); !strings.Contains(r, "High headline bounty, but low average payout") {
		t.Errorf("skewed $100k/$250 payout missing penalty reason: %q", r)
	}
	// Verify paused $50 cap gets 0.25x compared to identical cohort peer without cap.
	ref := prog(5, "hackerone")
	ref.TopBounty = ptr(1000.0)
	ref.Paid90d = ptr(10000.0)
	ref.AvgBounty = ptr(1000.0)
	pair := score(t, store.ScoreData{Programs: []store.ScoreProgram{pausedCap, ref}})
	if part(pair[3], Payout).Score >= part(pair[5], Payout).Score*0.30 {
		t.Errorf("paused cap score (%v) should be strongly cut vs ref (%v)", part(pair[3], Payout).Score, part(pair[5], Payout).Score)
	}
}

func TestV5AuthTestingBannedGateAndTargetAdjustments(t *testing.T) {
	webBanned := prog(1, "hackerone")
	webBanned.AuthTestingBanned = true
	webBanned.WebOrAPIScope = true

	sourceOnly := prog(2, "hackerone")
	sourceOnly.AuthTestingBanned = true
	sourceOnly.WebOrAPIScope = false

	d := store.ScoreData{
		Programs: []store.ScoreProgram{webBanned, sourceOnly},
		Recent: []store.ScoreEntry{
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), RegionalShard: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "gw.euce1.example.com", Apex: "example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), CoveredByWildcard: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "sub.example.com", Apex: "example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1), RichBusinessSurface: true,
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "api.example.com", Apex: "example.com"}}},
			{ProgramID: 2, AssetType: scope.AssetDomain, Bounty: true, AddedAt: days(1),
				Targets: []store.ScoreTarget{{Kind: scope.KindDomain, Value: "plain.example.com", Apex: "example.com"}}},
		},
	}
	scores := Compute(d, now, Presets[0])
	byID := map[int64]store.HuntDetail{}
	for _, sc := range scores {
		byID[sc.ProgramID] = sc.Detail
	}
	if byID[1].Gate != "auth_testing_banned" {
		t.Errorf("web auth-banned gate = %q, want auth_testing_banned", byID[1].Gate)
	}
	if byID[2].Gate != "" {
		t.Errorf("non-web auth-banned gate = %q, want empty", byID[2].Gate)
	}
	got := map[string]float64{}
	for _, ts := range ComputeTargets(d, scores, now) {
		got[ts.Value] = ts.Score
	}
	if !(got["gw.euce1.example.com"] < got["sub.example.com"] && got["sub.example.com"] < got["plain.example.com"] && got["plain.example.com"] < got["api.example.com"]) {
		t.Errorf("target v5 ordering wrong: %v", got)
	}
}
