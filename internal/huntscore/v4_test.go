package huntscore

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestV4CrowdedBugcrowdGiantVsQuietSmallProgram(t *testing.T) {
	giant := prog(1, "bugcrowd")
	giant.StartedAt = ptr(days(1000))
	giant.InScope, giant.Domains = 5, 5
	giant.Accepted90d = ptr(2)
	giant.Hunters = ptr(800)
	giant.RewardedReports = ptr(500)
	giant.KnownIssuesUnique = ptr(45)

	quiet := prog(2, "bugcrowd")
	quiet.StartedAt = ptr(days(1000))
	quiet.InScope, quiet.Domains = 5, 5
	quiet.Accepted90d = ptr(2)
	quiet.Hunters = ptr(3)
	quiet.RewardedReports = ptr(3)

	midA := prog(3, "bugcrowd")
	midA.StartedAt = ptr(days(500))
	midA.Accepted90d, midA.Hunters, midA.RewardedReports = ptr(10), ptr(40), ptr(30)

	midB := prog(4, "bugcrowd")
	midB.StartedAt = ptr(days(500))
	midB.Accepted90d, midB.Hunters, midB.RewardedReports = ptr(25), ptr(120), ptr(100)

	nonWeb := prog(5, "bugcrowd")
	nonWeb.StartedAt = ptr(days(500))
	nonWeb.InScope, nonWeb.Domains = 10, 0 // all non-web assets
	nonWeb.Accepted90d = ptr(10)

	s := score(t, store.ScoreData{Programs: []store.ScoreProgram{giant, quiet, midA, midB, nonWeb}})
	gc, qc := part(s[1], Competition), part(s[2], Competition)
	if qc.Score <= gc.Score {
		t.Fatalf("quiet small Bugcrowd program (%v) should outrank crowded giant (%v)", qc.Score, gc.Score)
	}
	gReasons := strings.Join(gc.Reasons, "|")
	if !strings.Contains(gReasons, "45 unique known issues recorded") || !strings.Contains(gReasons, "800 hunters for 5 in-scope assets") {
		t.Errorf("giant missing multi-signal crowding reasons: %q", gc.Reasons)
	}
	qReasons := strings.Join(qc.Reasons, "|")
	if !strings.Contains(qReasons, "Low accepted volume alone does not confirm low competition") {
		t.Errorf("mature low accepted volume should note uncertainty: %q", qc.Reasons)
	}
	// Non-web assets must contribute to scopeSurface so they are not treated as surface=1.
	if got := scopeSurface(nonWeb); got != 11 {
		t.Errorf("non-web scopeSurface = %v, want 11", got)
	}
}

func TestV4FloodedNewProgramSoftMaxAndSevereCrowdingDampener(t *testing.T) {
	progs := make([]store.ScoreProgram, 0, 8)
	flooded := prog(1, "hackerone")
	flooded.StartedAt = ptr(days(20))
	flooded.Reports90d = ptr(500)
	flooded.Hunters = ptr(300)
	flooded.TopBounty = ptr(20000.0)
	flooded.Paid90d = ptr(50000.0)
	flooded.AvgBounty = ptr(2500.0)
	flooded.Efficiency = ptr(95)
	flooded.FirstResponseHours = ptr(2.0)
	flooded.TriageHours = ptr(4.0)
	flooded.ValidationHours = ptr(8.0)
	progs = append(progs, flooded)

	for i := int64(2); i <= 7; i++ {
		p := prog(i, "hackerone")
		p.StartedAt = ptr(days(200))
		p.Reports90d = ptr(int(i * 5))
		p.Hunters = ptr(int(i * 3))
		progs = append(progs, p)
	}
	immatureZero := prog(8, "hackerone")
	immatureZero.StartedAt = ptr(days(10))
	immatureZero.Reports90d = ptr(0)
	immatureZero.Hunters = ptr(1)
	progs = append(progs, immatureZero)

	matureZero := prog(9, "hackerone")
	matureZero.StartedAt = ptr(days(100))
	matureZero.Reports90d = ptr(0)
	matureZero.Hunters = ptr(1)
	progs = append(progs, matureZero)

	d := store.ScoreData{
		Programs: progs,
		Recent:   []store.ScoreEntry{{ProgramID: 1, Identifier: "*.example.com", AssetType: scope.AssetWildcard, Bounty: true, AddedAt: days(1)}},
	}
	s := score(t, d)
	fc := part(s[1], Competition)
	if fc.Score >= 25 {
		t.Fatalf("flooded program competition score = %v, want < 25", fc.Score)
	}
	if strings.Contains(strings.Join(fc.Reasons, "|"), "not picked over yet") {
		t.Errorf("flooded new program should not receive launch boost: %q", fc.Reasons)
	}
	if !strings.Contains(strings.Join(fc.Reasons, "|"), "Heavy crowding dampens overall HuntScore") {
		t.Errorf("expected severe crowding dampener reason, got: %q", fc.Reasons)
	}
	// Undampened weighted sum for flooded.
	var undampened float64
	for _, pt := range s[1].Parts {
		undampened += pt.Weight * pt.Score
	}
	want := round1(undampened * (0.70 + 0.30*(fc.Score/25.0)))
	if math.Abs(s[1].Score-want) > 0.11 {
		t.Errorf("dampened score = %v, want ~%v (undampened %v)", s[1].Score, want, round1(undampened))
	}
	// TriageHours appears in Response reasons.
	if r := strings.Join(part(s[1], Response).Reasons, "|"); !strings.Contains(r, "Most reports triaged within ") {
		t.Errorf("response missing triage hours: %q", r)
	}
	// Immature 0-report program is not floored to 0.55, whereas mature 0-report program is.
	if part(s[8], Competition).Score <= part(s[9], Competition).Score {
		t.Errorf("immature 0-report (%v) should outscore mature 0-report (%v)", part(s[8], Competition).Score, part(s[9], Competition).Score)
	}
}

func TestV4AdvertisedCeilingVsActivePayerAndConfidence(t *testing.T) {
	ceilingOnly := prog(1, "hackerone")
	ceilingOnly.Reports90d = ptr(20)
	ceilingOnly.TopBounty = ptr(50000.0)
	ceilingOnly.FirstResponseHours = ptr(12.0)

	activePayer := prog(2, "hackerone")
	activePayer.Reports90d = ptr(20)
	activePayer.TopBounty = ptr(10000.0)
	activePayer.Paid90d = ptr(80000.0)
	activePayer.AvgBountyLow = ptr(1000.0)
	activePayer.AvgBounty = ptr(3000.0)
	activePayer.FirstResponseHours = ptr(12.0)

	midLowAvg := prog(3, "hackerone")
	midLowAvg.Reports90d = ptr(20)
	midLowAvg.TopBounty = ptr(10000.0)
	midLowAvg.Paid90d = ptr(80000.0)
	midLowAvg.AvgBountyLow = ptr(400.0)
	midLowAvg.AvgBounty = ptr(3000.0)
	midLowAvg.FirstResponseHours = ptr(12.0)

	small := prog(4, "hackerone")
	small.Reports90d = ptr(20)
	small.TopBounty = ptr(1000.0)
	small.Paid90d = ptr(5000.0)
	small.AvgBounty = ptr(500.0)
	small.FirstResponseHours = ptr(12.0)

	tiny := prog(5, "hackerone")
	tiny.Reports90d = ptr(20)
	tiny.TopBounty = ptr(500.0)
	tiny.Paid90d = ptr(1000.0)
	tiny.AvgBounty = ptr(200.0)
	tiny.FirstResponseHours = ptr(12.0)

	d := store.ScoreData{Programs: []store.ScoreProgram{ceilingOnly, activePayer, midLowAvg, small, tiny}}
	payoutPreset := FindPreset("payout")
	out := map[int64]store.HuntDetail{}
	for _, sc := range Compute(d, now, payoutPreset) {
		out[sc.ProgramID] = sc.Detail
	}

	cp, ap := part(out[1], Payout), part(out[2], Payout)
	if ap.Score <= cp.Score {
		t.Fatalf("active payer (%v) should beat advertised-ceiling-only (%v)", ap.Score, cp.Score)
	}
	if !strings.Contains(strings.Join(cp.Reasons, "|"), "Advertised ceiling only; no recent payout history") {
		t.Errorf("ceiling-only missing warning reason: %q", cp.Reasons)
	}
	if out[1].Confidence != "medium" {
		t.Errorf("ceiling-only on payout preset confidence = %q, want medium", out[1].Confidence)
	}
	if out[2].Confidence != "high" {
		t.Errorf("active payer confidence = %q, want high", out[2].Confidence)
	}
	// Midpoint avg (1000+3000)/2=2000 beats (400+3000)/2=1700 even with identical AvgBounty=3000.
	if ap.Score <= part(out[3], Payout).Score {
		t.Errorf("higher AvgBountyLow midpoint (%v) should outscore lower midpoint (%v)", ap.Score, part(out[3], Payout).Score)
	}
}

func TestV4ZeroRewardedMatureCeilingAndHighOnlyTiers(t *testing.T) {
	matureZero := prog(1, "hackerone")
	matureZero.StartedAt = ptr(days(120))
	matureZero.TopBounty = ptr(20000.0)
	matureZero.RewardedReports = ptr(0)

	matureWithRewards := prog(2, "hackerone")
	matureWithRewards.StartedAt = ptr(days(120))
	matureWithRewards.TopBounty = ptr(20000.0)
	matureWithRewards.RewardedReports = ptr(5)

	immatureZero := prog(3, "hackerone")
	immatureZero.StartedAt = ptr(days(10))
	immatureZero.TopBounty = ptr(20000.0)
	immatureZero.RewardedReports = ptr(0)

	highOnly := prog(4, "hackerone")
	highOnly.TopBounty = ptr(10000.0)
	highOnly.Paid90d = ptr(15000.0)
	highOnly.AvgBounty = ptr(1500.0)
	highOnly.Rewards = []platform.RewardRow{{Scope: "App", High: platform.RewardRange{Max: 5000}, Critical: platform.RewardRange{Max: 10000}}}

	allTiers := prog(5, "hackerone")
	allTiers.TopBounty = ptr(10000.0)
	allTiers.Paid90d = ptr(15000.0)
	allTiers.AvgBounty = ptr(1500.0)
	allTiers.Rewards = []platform.RewardRow{{Scope: "App", Medium: platform.RewardRange{Max: 1000}, High: platform.RewardRange{Max: 5000}, Critical: platform.RewardRange{Max: 10000}}}

	s := score(t, store.ScoreData{Programs: []store.ScoreProgram{matureZero, matureWithRewards, immatureZero, highOnly, allTiers}})
	mz, mr, iz := part(s[1], Payout), part(s[2], Payout), part(s[3], Payout)
	if !strings.Contains(strings.Join(mz.Reasons, "|"), "No rewarded reports recorded; advertised ceiling unverified") {
		t.Errorf("mature zero-rewarded missing reason: %q", mz.Reasons)
	}
	if math.Abs(mz.Score-round1(mr.Score*0.65)) > 0.11 {
		t.Errorf("mature zero-rewarded = %v, want 0.65x of %v", mz.Score, mr.Score)
	}
	if iz.Score != mr.Score {
		t.Errorf("immature zero-rewarded (%v) should not be penalized vs %v", iz.Score, mr.Score)
	}

	ho, at := part(s[4], Payout), part(s[5], Payout)
	if !strings.Contains(strings.Join(ho.Reasons, "|"), "Only high and critical severities pay bounties") {
		t.Errorf("high-only tiers missing reason: %q", ho.Reasons)
	}
	if math.Abs(ho.Score-round1(at.Score*0.85)) > 0.11 {
		t.Errorf("high-only tiers = %v, want 0.85x of %v", ho.Score, at.Score)
	}
}

func TestV4MissingStatsPlatformUnknownScore(t *testing.T) {
	p := prog(1, "inspectiv")
	p.StatsAt, p.StatsSourceAt, p.AcceptedAt = nil, nil, nil
	p.InScope, p.Domains = 5, 5
	d := score(t, store.ScoreData{Programs: []store.ScoreProgram{p}})[1]
	for _, key := range []string{Competition, Payout, Response} {
		pt := part(d, key)
		if pt.Known || pt.Score != 35 {
			t.Errorf("%s = %+v, want Known=false Score=35", key, pt)
		}
	}
	if d.Confidence != "low" {
		t.Errorf("confidence = %q, want low", d.Confidence)
	}
}

func TestV4CrowdStreamPaid90dDerivationStalenessAndCurrencyIsolation(t *testing.T) {
	shown := prog(1, "bugcrowd")
	shown.Currency, shown.StatsCurrency = "USD", ""
	shown.PayableAccepted90d = ptr(4)
	shown.ShownBounties90d = ptr(3200.0)

	zeroPayable := prog(2, "bugcrowd")
	zeroPayable.Currency, zeroPayable.StatsCurrency = "USD", ""
	zeroPayable.StartedAt = ptr(days(120))
	zeroPayable.PayableAccepted90d = ptr(0)

	avgEst := prog(3, "bugcrowd")
	avgEst.Currency, avgEst.StatsCurrency = "USD", "USD"
	avgEst.PayableAccepted90d = ptr(5)
	avgEst.AvgBountyLow = ptr(200.0)
	avgEst.AvgBounty = ptr(600.0)

	mismatchUnit := prog(4, "bugcrowd")
	mismatchUnit.Currency, mismatchUnit.StatsCurrency = "EUR", ""
	mismatchUnit.PayableAccepted90d = ptr(5)
	mismatchUnit.AvgBounty = ptr(500.0) // StatsCurrency missing; must not mix Currency=EUR with unlabelled avg

	staleAccepted := prog(5, "bugcrowd")
	staleAccepted.Currency, staleAccepted.StatsCurrency = "USD", ""
	staleAccepted.AcceptedAt = ptr(now.Add(-AcceptedMaxAge - time.Second))
	staleAccepted.Accepted90d = ptr(10)
	staleAccepted.PayableAccepted90d = ptr(4)
	staleAccepted.ShownBounties90d = ptr(3200.0)

	staleStats := prog(6, "bugcrowd")
	staleStats.StatsAt = ptr(now.Add(-StatsMaxAge - time.Second))
	staleStats.AcceptedAt = nil
	staleStats.Hunters = ptr(500)
	staleStats.KnownIssuesUnique = ptr(20)
	staleStats.AvgBountyLow = ptr(400.0)
	staleStats.TriageHours = ptr(6.0)
	staleStats.BountyHours = ptr(12.0)

	s := score(t, store.ScoreData{Programs: []store.ScoreProgram{shown, zeroPayable, avgEst, mismatchUnit, staleAccepted, staleStats}})
	if r := strings.Join(part(s[1], Payout).Reasons, "|"); !strings.Contains(r, "≈$3.2k estimated paid in the last 90 days") {
		t.Errorf("shown CrowdStream paid90 derivation = %q", r)
	}
	if r := strings.Join(part(s[2], Payout).Reasons, "|"); !strings.Contains(r, "No payouts recorded in the last 90 days") {
		t.Errorf("zero payable CrowdStream paid90 derivation = %q", r)
	}
	if r := strings.Join(part(s[3], Payout).Reasons, "|"); !strings.Contains(r, "≈$2k estimated paid in the last 90 days") {
		t.Errorf("avg-estimated CrowdStream paid90 derivation = %q", r)
	}
	if part(s[4], Payout).Known {
		t.Errorf("mismatched/missing StatsCurrency must not estimate Paid90d from AvgBounty: %+v", part(s[4], Payout))
	}
	if part(s[5], Payout).Known {
		t.Errorf("stale AcceptedAt must not derive Paid90d: %+v", part(s[5], Payout))
	}
	if !strings.Contains(strings.Join(part(s[5], Competition).Reasons, "|"), staleHistoryReason) {
		t.Errorf("stale AcceptedAt missing history warning: %q", part(s[5], Competition).Reasons)
	}
	for _, key := range []string{Competition, Payout, Response} {
		pt := part(s[6], key)
		if pt.Known || !strings.Contains(strings.Join(pt.Reasons, "|"), staleStatsReason) {
			t.Errorf("stale StatsAt %s = %+v", key, pt)
		}
	}
}
